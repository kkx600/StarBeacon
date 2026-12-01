package intelligence

import (
	"context"
	"encoding/json"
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

func fetchTAXII(ctx context.Context, client *http.Client, u *url.URL, source SourceSpec, secret, mode, cursor string) (Feed, error) {
	query := url.Values{"limit": {"500"}, "match[type]": {"indicator"}, "match[spec_version]": {"2.1"}}
	var watermark time.Time
	if mode == "incremental" && cursor != "" {
		var err error
		watermark, err = time.Parse(time.RFC3339Nano, cursor)
		if err != nil || !validTime(watermark) {
			return Feed{}, ErrInput
		}
		// 同一加入时刻的记录在后续同步中可能增加，重叠一个最小精度并按版本去重。
		query.Set("added_after", watermark.Add(-time.Nanosecond).UTC().Format(time.RFC3339Nano))
	}
	seen := map[string]bool{}
	left := MaxBytes
	var out Feed
	var previous time.Time
	for range 16 {
		u.RawQuery = query.Encode()
		raw, headers, err := fetchPage(ctx, client, u, source, secret, left)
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
		if len(page.Objects) > 0 {
			first, e1 := time.Parse(time.RFC3339Nano, headers.Get("X-TAXII-Date-Added-First"))
			last, e2 := time.Parse(time.RFC3339Nano, headers.Get("X-TAXII-Date-Added-Last"))
			if e1 != nil || e2 != nil || !validTime(first) || !validTime(last) || last.Before(first) || first.Before(previous) ||
				(!watermark.IsZero() && previous.IsZero() && first.Before(watermark)) {
				return Feed{}, ErrUpstream
			}
			previous = last
			if last.After(watermark) {
				watermark = last
			}
		}
		parsed, err := parseSTIXObjects(page.Objects)
		if err != nil {
			return Feed{}, err
		}
		out.Versions = append(out.Versions, parsed.Versions...)
		out.Skipped += parsed.Skipped
		if len(out.Versions)+out.Skipped > MaxItems {
			return Feed{}, ErrLimit
		}
		out.Pages = append(out.Pages, raw)
		left -= len(raw)
		if !page.More {
			if !watermark.IsZero() {
				out.Cursor = watermark.UTC().Format(time.RFC3339Nano)
			}
			return out, nil
		}
		if page.Next != "" {
			if !textValid(page.Next, 1024) || seen[page.Next] {
				return Feed{}, ErrUpstream
			}
			seen[page.Next] = true
			query.Set("next", page.Next)
			continue
		}
		// 部分标准服务用日期回退分页，无对象位置时只按严格前移的日期继续。
		after := previous.Add(-time.Nanosecond).UTC().Format(time.RFC3339Nano)
		if query.Get("added_after") == after {
			return Feed{}, ErrUpstream
		}
		query.Del("next")
		query.Set("added_after", after)
	}
	return Feed{}, ErrLimit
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
