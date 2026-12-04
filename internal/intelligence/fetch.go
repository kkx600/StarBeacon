package intelligence

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/outbound"
)

const taxiiMedia = "application/taxii+json;version=2.1"

func Fetch(ctx context.Context, policy outbound.Policy, source SourceSpec, secret, mode, cursor string) (Feed, error) {
	if source.Endpoint == "" || source.Validate(policy, secret) != nil || (source.Method == "search" && mode != "incremental") {
		return Feed{}, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 17*time.Second)
	defer cancel()
	client := policy.HTTPClient()
	defer client.CloseIdleConnections()
	u, _ := policy.URL(source.Endpoint)
	if source.Format == STIX {
		return fetchTAXII(ctx, client, u, source, secret, mode, cursor)
	}
	raw, _, err := fetchPage(ctx, client, u, source, secret, MaxBytes)
	if err != nil {
		return Feed{}, err
	}
	return Parse(MISP, raw)
}

// 完整同步保留原有日期游标。未结束的增量批次同时保存供应方位置和原查询的时间条件。
type taxiiPosition struct {
	After string    `json:"added_after,omitempty"`
	Next  string    `json:"next,omitempty"`
	Last  time.Time `json:"last"`
}

func readTAXIIPosition(cursor string) (p taxiiPosition, err error) {
	if cursor == "" {
		return p, nil
	}
	if !strings.HasPrefix(cursor, "{") {
		p.Last, err = time.Parse(time.RFC3339Nano, cursor)
		if err != nil || !validTime(p.Last) {
			return p, ErrInput
		}
		// 边界可能增加同一加入时刻的记录，重复版本由写入事务识别。
		p.After = p.Last.Add(-time.Nanosecond).UTC().Format(time.RFC3339Nano)
		return p, nil
	}
	if len(cursor) > 8192 || json.Unmarshal([]byte(cursor), &p) != nil || !validTime(p.Last) ||
		(p.Next == "" && p.After == "") || (p.Next != "" && !textValid(p.Next, 1024)) {
		return p, ErrInput
	}
	if p.After != "" {
		after, err := time.Parse(time.RFC3339Nano, p.After)
		if err != nil || after.After(p.Last) {
			return p, ErrInput
		}
	}
	return p, nil
}

func nextTAXIIBatch(out Feed, mode string, position taxiiPosition) (Feed, error) {
	if mode != "incremental" || len(out.Pages) == 0 {
		return Feed{}, ErrLimit
	}
	cursor, err := json.Marshal(position)
	if err != nil {
		return Feed{}, err
	}
	out.Cursor, out.More = string(cursor), true
	return out, nil
}

func fetchTAXII(ctx context.Context, client *http.Client, u *url.URL, source SourceSpec, secret, mode, cursor string) (Feed, error) {
	var position taxiiPosition
	if mode == "incremental" {
		var err error
		position, err = readTAXIIPosition(cursor)
		if err != nil {
			return Feed{}, err
		}
	}
	query := url.Values{"limit": {"500"}, "match[type]": {"indicator"}, "match[spec_version]": {"2.1"}}
	if position.After != "" {
		query.Set("added_after", position.After)
	}
	if position.Next != "" {
		query.Set("next", position.Next)
	}
	seen := map[string]bool{position.Next: true}
	left := MaxBytes
	var out Feed
	for range 16 {
		u.RawQuery = query.Encode()
		raw, headers, err := fetchPage(ctx, client, u, source, secret, left)
		if errors.Is(err, ErrLimit) {
			return nextTAXIIBatch(out, mode, position)
		}
		if err != nil {
			return Feed{}, err
		}
		var page struct {
			Objects []json.RawMessage `json:"objects"`
			More    bool              `json:"more"`
			Next    string            `json:"next"`
		}
		if !utf8.Valid(raw) || !validDocument(raw) || json.Unmarshal(raw, &page) != nil || page.Objects == nil ||
			(page.More && len(page.Objects) == 0) || (!page.More && page.Next != "") {
			return Feed{}, ErrUpstream
		}
		if len(out.Versions)+out.Skipped+len(page.Objects) > MaxItems {
			return nextTAXIIBatch(out, mode, position)
		}
		if len(page.Objects) > 0 {
			first, e1 := time.Parse(time.RFC3339Nano, headers.Get("X-TAXII-Date-Added-First"))
			last, e2 := time.Parse(time.RFC3339Nano, headers.Get("X-TAXII-Date-Added-Last"))
			if e1 != nil || e2 != nil || !validTime(first) || !validTime(last) || last.Before(first) || first.Before(position.Last) {
				return Feed{}, ErrUpstream
			}
			position.Last = last.UTC()
		}
		parsed, err := parseSTIXObjects(page.Objects)
		if err != nil {
			return Feed{}, err
		}
		out.Versions = append(out.Versions, parsed.Versions...)
		out.Skipped += parsed.Skipped
		out.Pages = append(out.Pages, raw)
		left -= len(raw)
		if !page.More {
			if !position.Last.IsZero() {
				out.Cursor = position.Last.Format(time.RFC3339Nano)
			}
			return out, nil
		}
		position.Next = page.Next
		if page.Next != "" {
			if !textValid(page.Next, 1024) || seen[page.Next] {
				return Feed{}, ErrUpstream
			}
			seen[page.Next] = true
			query.Set("next", page.Next)
		} else {
			after := position.Last.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			if position.After == after {
				return Feed{}, ErrUpstream
			}
			position.After = after
			query.Del("next")
			query.Set("added_after", after)
		}
		if len(out.Versions)+out.Skipped == MaxItems || left == 0 {
			break
		}
	}
	return nextTAXIIBatch(out, mode, position)
}

func fetchPage(ctx context.Context, client *http.Client, u *url.URL, source SourceSpec, secret string, limit int) ([]byte, http.Header, error) {
	if limit <= 0 {
		return nil, nil, ErrLimit
	}
	method, media, body := http.MethodGet, "application/json", io.Reader(nil)
	if source.Format == STIX {
		media = taxiiMedia
	}
	if source.Method == "search" {
		method = http.MethodPost
		body = strings.NewReader(`{"returnFormat":"json","page":1,"limit":2001}`)
	}
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, nil, ErrInput
	}
	r.Header.Set("Accept", media)
	if body != nil {
		r.Header.Set("Content-Type", media)
	}
	switch source.Auth {
	case "basic":
		r.SetBasicAuth(source.Username, secret)
	case "token":
		token := secret
		if source.Format == STIX {
			token = "Bearer " + token
		}
		r.Header.Set("Authorization", token)
	}
	response, err := client.Do(r)
	if err != nil {
		return nil, nil, ErrUpstream
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, nil, ErrUpstream
	}
	actual, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (source.Format == STIX && (actual != "application/taxii+json" || params["version"] != "2.1")) ||
		(source.Format == MISP && actual != media) {
		return nil, nil, ErrUpstream
	}
	if response.ContentLength > int64(limit) {
		return nil, nil, ErrLimit
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) == 0 {
		return nil, nil, ErrUpstream
	}
	if len(raw) > limit {
		return nil, nil, ErrLimit
	}
	return raw, response.Header, nil
}
