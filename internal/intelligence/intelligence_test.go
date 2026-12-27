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

func TestIntelDomainSuffixMatchesOnlyCompleteChildLabels(t *testing.T) {
	raw := indicator(70, "[domain-name:value LIKE '%.Example.Org']")
	bundle := []byte(`{"type":"bundle","objects":[` + raw + `]}`)
	feed, err := Parse(STIX, bundle)
	if err != nil || len(feed.Versions) != 1 || feed.Versions[0].Value != "example.org" || feed.Versions[0].Kind != "domain_suffix" {
		t.Fatal("显式后缀解析错误", feed, err)
	}
	matcher := NewMatcher([]Indicator{{Version: feed.Versions[0], SourceID: "feed"}})
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"Child.Example.ORG.", true}, {"a.b.example.org", true}, {"example.org", false},
		{"notexample.org", false}, {"example.org.other", false},
	} {
		alert := model.Alert{ObservedAt: feed.Versions[0].ValidFrom}
		alert.HTTP.Hostname = tc.name
		hits, overflow := matcher.Match(alert, "alerts", Observations(alert), nil)
		if overflow || (len(hits) == 1) != tc.want || len(hits) > 1 {
			t.Fatalf("域名 %s 的命中为 %+v", tc.name, hits)
		}
		if tc.want && (hits[0].IndicatorValue != "example.org" || hits[0].Field != "http.hostname" || hits[0].Value == hits[0].IndicatorValue) {
			t.Fatal("命中未保留观测域名和后缀", hits)
		}
	}
	for _, pattern := range []string{"[domain-name:value LIKE '%example.org']", "[domain-name:value LIKE '%.a_b.org']", "[url:value LIKE '%.example.org']"} {
		page, err := Parse(STIX, []byte(`{"type":"bundle","objects":[`+indicator(71, pattern)+`]}`))
		if err != nil || page.Preview().Skipped != 1 {
			t.Fatal("其他通配表达式应留在预览", pattern, err)
		}
	}
	changed := strings.Replace(raw, `"type":"indicator"`, `"type":"indicator","description":"重传不同对象"`, 1)
	if _, err := ArchivedSTIXObjects([][]byte{bundle, []byte(`{"objects":[` + changed + `]}`)}); !errors.Is(err, ErrInput) {
		t.Fatal("同一上游版本出现不同原文", err)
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

func TestTAXIIIncrementalBatchResumesOriginalFilter(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		pages, perPage, padding, firstBatch int
	}{
		{"页数", 17, 1, 0, 16},
		{"条数", 5, 500, 0, MaxItems},
		{"字节", 2, 1, MaxBytes / 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const start = "2026-01-01T00:00:00Z"
			const stamp = "2026-01-01T00:00:01Z"
			var failOnce, checkFilter atomic.Bool
			checkFilter.Store(true)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if after := query.Get("added_after"); checkFilter.Load() && after != "2025-12-31T23:59:59.999999999Z" {
					t.Errorf("续页改变了原日期条件 %q", after)
				}
				page := 1
				if token := query.Get("next"); token != "" {
					if _, err := fmt.Sscanf(token, "offset+/%d", &page); err != nil || page < 2 || page > tc.pages {
						t.Errorf("续页令牌错误 %q", token)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
				}
				if page == tc.pages && failOnce.Swap(false) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", taxiiMedia)
				w.Header().Set("X-TAXII-Date-Added-First", stamp)
				w.Header().Set("X-TAXII-Date-Added-Last", stamp)
				var objects []string
				for i := 0; i < tc.perPage; i++ {
					objects = append(objects, indicator((page-1)*tc.perPage+i+1, "[domain-name:value = 'batch.example.test']"))
				}
				tail := ""
				if page < tc.pages {
					tail = fmt.Sprintf(`,"more":true,"next":"offset+/%d"`, page+1)
				}
				fmt.Fprintf(w, `{"objects":[%s]%s}%s`, strings.Join(objects, ","), tail, strings.Repeat(" ", tc.padding))
			}))
			defer server.Close()
			source := SourceSpec{Name: "分页夹具", Owner: "验收", License: "测试授权", Residency: "隔离环境", Sharing: "tenant", Trust: "trusted", Format: STIX, Endpoint: server.URL + "/objects/", Auth: "none", Method: "get"}
			policy := outbound.Policy{Development: true, PrivateNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
			first, err := Fetch(t.Context(), policy, source, "", "incremental", start)
			if err != nil || len(first.Versions) != tc.firstBatch || !first.More || first.Cursor == "" {
				t.Fatalf("首批进度不符，%d 条，尚有下一页 %t，错误 %v", len(first.Versions), first.More, err)
			}
			position, err := readTAXIIPosition(first.Cursor)
			if err != nil || position.Next == "" || position.After != "2025-12-31T23:59:59.999999999Z" {
				t.Fatal("首批回执没有保留原查询位置", err)
			}
			failOnce.Store(true)
			if _, err := Fetch(t.Context(), policy, source, "", "incremental", first.Cursor); !errors.Is(err, ErrUpstream) {
				t.Fatal("服务错误被写成同步成功", err)
			}
			next, err := Fetch(t.Context(), policy, source, "", "incremental", first.Cursor)
			if err != nil || next.More || next.Cursor != stamp {
				t.Fatal("重试未完成末批或未恢复日期游标", err)
			}
			ids := map[string]bool{}
			for _, group := range [][]Version{first.Versions, next.Versions} {
				for _, v := range group {
					ids[v.UpstreamID] = true
				}
			}
			if len(ids) != tc.pages*tc.perPage || len(first.Versions)+len(next.Versions) != len(ids) {
				t.Fatal("跨批丢失或重复指标", len(ids))
			}
			checkFilter.Store(false)
			if _, err := Fetch(t.Context(), policy, source, "", "full", ""); !errors.Is(err, ErrLimit) {
				t.Fatal("不完整的全量快照得到接纳", err)
			}
		})
	}
}

func TestFileDigestsMatchOnlyCompleteFiles(t *testing.T) {
	doc := model.Alert{}
	doc.Event.Kind = "fileinfo"
	const event = `{"fileinfo":{"state":"%s","gaps":false,"size":17,"md5":"33417c579cd6472a724d082602a81d0e"}}`
	doc.Event.Original = fmt.Sprintf(event, "CLOSED")
	if values := Observations(doc); len(values) != 1 || values[0].Field != "fileinfo.md5" {
		t.Fatal("完整文件的摘要没有参与匹配", values)
	}
	doc.Event.Original = fmt.Sprintf(event, "TRUNCATED")
	if values := Observations(doc); len(values) != 0 {
		t.Fatal("残片摘要参与了匹配", values)
	}
}
