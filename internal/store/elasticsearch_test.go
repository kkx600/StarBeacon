package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/model"
)

func TestBulkDoesNotUseHTTP200AsWholeBatchSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errors":true,"items":[{"create":{"_id":"one","status":201}},{"create":{"_id":"two","status":429}}]}`))
	}))
	defer server.Close()
	es, e := OpenES(server.URL, "")
	if e != nil {
		t.Fatal(e)
	}
	errs := es.Bulk(context.Background(), "index", []model.Alert{{EventID: "one"}, {EventID: "two"}})
	if len(errs) != 2 || errs[0] != nil || errs[1] == nil {
		t.Fatal("部分写入失败被全批确认")
	}
}
func TestConflictMustVerifyImmutableSource(t *testing.T) {
	for _, matches := range []bool{true, false} {
		t.Run(map[bool]string{true: "同一来源重投", false: "标识冲突"}[matches], func(t *testing.T) {
			want := model.Alert{TenantID: "tenant_a", EventID: "one", RawSHA256: "digest", SourceGenerationID: "src_a", SourceOffset: "0"}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/index/_mget" {
					_, _ = w.Write([]byte(`{"items":[{"create":{"_id":"one","status":409}}]}`))
					return
				}
				stored := want
				if !matches {
					stored.TenantID = "tenant_b"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"docs": []any{map[string]any{"_id": "one", "found": true, "_source": stored}}})
			}))
			defer server.Close()
			es, _ := OpenES(server.URL, "")
			errs := es.Bulk(context.Background(), "index", []model.Alert{want})
			if (errs[0] == nil) != matches {
				t.Fatal("409 未校验原始身份")
			}
		})
	}
}

func TestRedeliveredBatchIsVerifiedInGroups(t *testing.T) {
	items := make([]model.Alert, 250)
	results := make([]any, len(items))
	for i := range items {
		items[i] = model.Alert{TenantID: "tenant_a", EventID: fmt.Sprintf("event_%d", i), RawSHA256: "digest"}
		results[i] = map[string]any{"create": map[string]any{"_id": items[i].EventID, "status": 409}}
	}
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/index/_mget" {
			_ = json.NewEncoder(w).Encode(map[string]any{"items": results})
			return
		}
		reads++
		var request struct{ IDs []string }
		_ = json.NewDecoder(r.Body).Decode(&request)
		docs := []any{}
		for _, id := range request.IDs {
			stored := model.Alert{TenantID: "tenant_a", EventID: id, RawSHA256: "digest"}
			if id == "event_120" {
				stored.RawSHA256 = "other"
			}
			docs = append(docs, map[string]any{"_id": id, "found": true, "_source": stored})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"docs": docs})
	}))
	defer server.Close()
	es, _ := OpenES(server.URL, "")
	for i, err := range es.Bulk(context.Background(), "index", items) {
		if (err != nil) != (i == 120) {
			t.Fatal("批量核对的结果没有对应到原事件", i, err)
		}
	}
	if reads != 3 {
		t.Fatal("重投批次没有合并读取", reads)
	}
}

func TestSearchBoundsPreventUnboundedRequests(t *testing.T) {
	valid := model.SearchRequest{Start: time.Now().Add(-time.Hour), End: time.Now(), Page: 1, PageSize: 20}
	for _, mutate := range []func(*model.SearchRequest){func(q *model.SearchRequest) { q.Page = int(^uint(0) >> 1) }, func(q *model.SearchRequest) { q.PageSize = 101 }, func(q *model.SearchRequest) { q.Start = q.End.Add(-32 * 24 * time.Hour) }, func(q *model.SearchRequest) { q.SourceIP = "x OR tenant_id:*" }} {
		q := valid
		mutate(&q)
		if ValidateSearch(&q) == nil {
			t.Fatal("无效检索没有被限制")
		}
	}
}
func TestSearchPinsTenantAndSearchesTransport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sb-v2-alerts-*/_search" {
			t.Errorf("索引范围未限定共享告警索引：%s", r.URL.Path)
		}
		var body map[string]any
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			t.Error(e)
		}
		filters := body["query"].(map[string]any)["bool"].(map[string]any)["filter"].([]any)
		if filters[0].(map[string]any)["term"].(map[string]any)["tenant_id"] != "tenant_a" {
			t.Error("缺少租户过滤")
		}
		protocol := filters[2].(map[string]any)["bool"].(map[string]any)["should"].([]any)
		if protocol[1].(map[string]any)["term"].(map[string]any)["network.transport"] != "tcp" {
			t.Error("TCP 无法按传输层协议筛选")
		}
		if r.URL.Query().Get("allow_partial_search_results") != "false" || r.URL.Query().Get("ignore_unavailable") == "true" || body["timeout"] != searchTimeout {
			t.Error("检索未拒绝部分结果或没有查询期限")
		}
		_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":0,"successful":0,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`))
	}))
	defer server.Close()
	es, _ := OpenES(server.URL, "")
	_, e := es.Search(context.Background(), "tenant_a", model.SearchRequest{Start: time.Now().Add(-time.Hour), End: time.Now(), Protocol: "TCP"})
	if e != nil {
		t.Fatal(e)
	}
}

// 数据没有在时限内读完时要能与服务故障区分，用户才知道该缩小范围。
func TestSlowSearchIsDistinguishedFromFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		_, _ = w.Write([]byte(`{"timed_out":true,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":3,"relation":"gte"},"hits":[]}}`))
	}))
	es, _ := OpenES(server.URL, "")
	for _, page := range []int{1, 2000} {
		if _, err := es.Search(t.Context(), "tenant_a", model.SearchRequest{Start: time.Now().Add(-time.Hour), End: time.Now(), Page: page, PageSize: 20}); !errors.Is(err, ErrSearchSlow) {
			t.Error("没有说明检索超时", page, err)
		}
	}
	server.Close()
	if _, err := es.Search(t.Context(), "tenant_a", model.SearchRequest{Start: time.Now().Add(-time.Hour), End: time.Now()}); err == nil || errors.Is(err, ErrSearchSlow) {
		t.Error("服务故障被当成检索超时", err)
	}
}

func TestPermanentMappingFailureIsClassified(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errors":true,"items":[{"create":{"_id":"one","status":400,"error":{"type":"document_parsing_exception"}}}]}`))
	}))
	defer server.Close()
	es, e := OpenES(server.URL, "")
	if e != nil {
		t.Fatal(e)
	}
	errs := es.Bulk(context.Background(), "index", []model.Alert{{EventID: "one"}})
	var failure *IndexItemError
	if len(errs) != 1 || !errors.As(errs[0], &failure) || failure.Status != 400 {
		t.Fatal("永久映射错误不能与瞬时拒绝区分")
	}
}

func TestProtocolSearchAcceptsDisplayedNames(t *testing.T) {
	for input, want := range map[string][]string{
		"HTTPS":      {`"network.protocol":"tls"`, `"destination.port":[443,8443]`},
		"PostgreSQL": {`"network.protocol":"pgsql"`},
		"HTTP/2":     {`"network.protocol":"http2"`},
		"ssh":        {`"network.protocol":"ssh"`, `"network.transport":"ssh"`},
	} {
		query, err := eventQuery("tenant_a", model.SearchRequest{Protocol: input}, []string{"flow"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(query)
		for _, term := range want {
			if !strings.Contains(string(raw), term) {
				t.Error("协议条件没有对应到引擎标识", input, string(raw))
			}
		}
		if input != "HTTPS" && strings.Contains(string(raw), "destination.port") {
			t.Error("其他协议不应限制端口", input)
		}
	}
}
