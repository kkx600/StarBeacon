package intelligence

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
)

const day = "2026-01-01T00:00:00Z"

func indicator(id int, pattern string) string {
	return fmt.Sprintf(`{"id":"indicator--00000000-0000-4000-8000-%012d","type":"indicator","spec_version":"2.1","pattern_type":"stix","pattern":%q,"modified":%q,"valid_from":%q}`, id, pattern, day, day)
}

func TestIntelSTIXValuesAndUnsupportedPatterns(t *testing.T) {
	patterns := []struct{ pattern, kind, value string }{
		{"[ipv4-addr:value = '192.0.2.151/24']", "cidr", "192.0.2.0/24"},
		{"[ipv6-addr:value = '2001:db8::1']", "ip", "2001:db8::1"},
		{"[domain-name:value = 'EXAMPLE.ORG.']", "domain", "example.org"},
		{"[url:value = 'HTTPS://EXAMPLE.ORG/A%2fb?X=b&a=A']", "url", "https://example.org/A%2fb?X=b&a=A"},
		{"[file:hashes.'SHA-256' = '" + strings.Repeat("AB", 32) + "']", "sha256", strings.Repeat("ab", 32)},
		{"[domain-name:value = 'example.org' OR domain-name:value = 'example.net']", "", ""},
	}
	var values []string
	for i, item := range patterns {
		values = append(values, indicator(i+1, item.pattern))
	}
	values = append(values, strings.TrimSuffix(indicator(9, "[domain-name:value = 'old.example']"), "}")+`,"revoked":true}`, `{"type":"identity"}`)
	data := []byte(`{"type":"bundle","objects":[` + strings.Join(values, ",") + `]}`)
	feed, err := Parse(STIX, data)
	if err != nil {
		t.Fatal(err)
	}
	preview := feed.Preview()
	if preview.Supported != 5 || preview.Skipped != 2 || preview.Withdrawn != 1 || len(preview.Items) != 6 {
		t.Fatal("情报分类不符", preview)
	}
	for i, item := range patterns {
		if feed.Versions[i].Kind != item.kind || feed.Versions[i].Value != item.value {
			t.Fatalf("第 %d 个规范值错误：%+v", i, feed.Versions[i])
		}
	}
	if _, err := Parse(STIX, []byte(`{"type":"bundle","objects":[],"Objects":[]}`)); !errors.Is(err, ErrInput) {
		t.Fatal("接受了有歧义的来源文档", err)
	}
	if _, err := Parse(STIX, []byte(`{"type":"bundle","objects":[`+indicator(1, "[ipv6-addr:value = '192.0.2.100']")+`]}`)); !errors.Is(err, ErrInput) {
		t.Fatal("IPv6 字段接受了 IPv4 值", err)
	}
}

func TestIntelMISPAndObservationEvidence(t *testing.T) {
	const ipID = "00000000-0000-4000-8000-000000000001"
	const domainID = "00000000-0000-4000-8000-000000000002"
	at, _ := time.Parse(time.RFC3339, day)
	raw := fmt.Sprintf(`{"response":[{"Event":{"Attribute":[{"uuid":%q,"type":"ip-dst","value":"192.0.2.12","to_ids":true,"timestamp":%q},{"uuid":%q,"type":"hostname","value":"example.test","to_ids":true,"timestamp":%d}]}}]}`,
		ipID, fmt.Sprint(at.Unix()), domainID, at.Unix())
	feed, err := Parse(MISP, []byte(raw))
	if err != nil || len(feed.Versions) != 2 {
		t.Fatal(feed, err)
	}
	matcher := NewMatcher([]Indicator{{Version: feed.Versions[0], SourceID: "misp"}, {Version: feed.Versions[1], SourceID: "misp"}})
	doc := model.Alert{TenantID: "tenant", EventID: "event", ObservedAt: at.Add(time.Hour)}
	doc.Source.IP, doc.Destination.IP, doc.HTTP.Hostname, doc.HTTP.Path = "192.0.2.12", "198.51.100.11", "notexample.test", "/Case%2Fab"
	doc.Event.Kind, doc.Event.Original = "tls", `{"tls":{"sni":"child.example.test","fingerprint":"0123456789abcdef0123456789abcdef"}}`
	observations := Observations(doc)
	if hits, overflow := matcher.Match(doc, "context", observations, nil); len(hits) != 0 || overflow || len(observations) != 4 {
		t.Fatal("相似域、相对路径、指纹或方向错误形成命中", observations, hits)
	}
	doc.Destination.IP, doc.HTTP.Hostname = doc.Source.IP, "EXAMPLE.TEST:443"
	hits, _ := matcher.Match(doc, "context", Observations(doc), nil)
	if len(hits) != 2 || hits[0].Field != "destination.ip" || hits[1].Field != "http.hostname" || hits[0].ID == hits[1].ID {
		t.Fatal("观察字段或命中身份错误", hits)
	}
	removed := fmt.Sprintf(`{"Attribute":[{"uuid":%q,"type":"ip-dst","timestamp":%d,"deleted":true}]}`, ipID, at.Add(time.Hour).Unix())
	if feed, err := Parse(MISP, []byte(removed)); err != nil || feed.Versions[0].State != Withdrawn {
		t.Fatal("删除没有转成上游撤回", feed, err)
	}
}

func TestIntelFetchTAXIICursorAndMISPJSON(t *testing.T) {
	const second = "2026-01-01T00:00:02Z"
	secret := "controlled_fixture_token"
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/collections/test/objects/":
			calls.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+secret || r.Method != "GET" || r.Header.Get("Accept") != taxiiMedia || r.URL.Query().Get("match[type]") != "indicator" {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", taxiiMedia)
			if r.URL.Query().Get("next") == "second" {
				w.Header().Set("X-TAXII-Date-Added-First", second)
				w.Header().Set("X-TAXII-Date-Added-Last", second)
				_, _ = fmt.Fprint(w, `{"objects":[`+indicator(2, "[domain-name:value = 'second.example']")+`]}`)
			} else if after := r.URL.Query().Get("added_after"); after != "" {
				if after != "2026-01-01T00:00:01.999999999Z" {
					t.Error("TAXII 日期游标未保留边界", after)
				}
				_, _ = fmt.Fprint(w, `{"objects":[]}`)
			} else {
				w.Header().Set("X-TAXII-Date-Added-First", day)
				w.Header().Set("X-TAXII-Date-Added-Last", day)
				_, _ = fmt.Fprint(w, `{"objects":[`+indicator(1, "[domain-name:value = 'first.example']")+`],"more":true,"next":"second"}`)
			}
		case "/attributes/restSearch":
			if r.Header.Get("Authorization") != secret || r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"response":{"Attribute":[]}}`)
		default:
			http.Redirect(w, r, "/attributes/restSearch", http.StatusFound)
		}
	}))
	defer srv.Close()
	policy := outbound.Policy{Development: true, PrivateNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	source := SourceSpec{Name: "夹具", Owner: "验收", License: "测试授权", Residency: "本地", Sharing: "tenant", Trust: "trusted", Format: STIX,
		Endpoint: srv.URL + "/api/collections/test/objects/", Auth: "token", Method: "get"}
	first, err := Fetch(t.Context(), policy, source, secret, "full", "")
	if err != nil || len(first.Versions) != 2 || first.Cursor != second || calls.Load() != 2 {
		t.Fatal("TAXII 同步未读取全部分页", first, err)
	}
	next, err := Fetch(t.Context(), policy, source, secret, "incremental", first.Cursor)
	if err != nil || len(next.Versions) != 0 || next.Cursor != second || calls.Load() != 3 {
		t.Fatal("空增量推进了游标或重复导入", next, err)
	}
	source.Format, source.Method, source.Endpoint = MISP, "search", srv.URL+"/attributes/restSearch"
	if _, err := Fetch(t.Context(), policy, source, secret, "incremental", ""); err != nil {
		t.Fatal("MISP JSON 认证失败", err)
	}
	if _, err := Fetch(t.Context(), policy, source, secret, "full", ""); !errors.Is(err, ErrInput) {
		t.Fatal("不完整的 MISP 搜索结果被接纳为全量", err)
	}
	source.Method, source.Endpoint = "get", srv.URL+"/redirect"
	if _, err := Fetch(context.Background(), policy, source, secret, "incremental", ""); !errors.Is(err, ErrUpstream) {
		t.Fatal("来源连接器跟随了重定向", err)
	}
}
