package store

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v9/esapi"
	"github.com/kkx600/StarBeacon/internal/analytics"
)

func TestMonitoringCoverageRejectsPartialSearchAndUnverifiableEvidence(t *testing.T) {
	start := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	window := analytics.Window{Start: start, End: start.Add(10 * time.Second)}
	const empty = `{"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"aggregations":{"assets":{"buckets":{"asset_a":{"doc_count":0,"latest":{"hits":{"hits":[]}}}}},"quality":{"value":{"slots":0,"latest":0}}}}`
	for _, tt := range []struct {
		name, body string
		failed     bool
	}{
		{"完整空结果", empty, false},
		{"超时", strings.Replace(empty, `"timed_out":false`, `"timed_out":true`, 1), true},
		{"分片失败", strings.Replace(empty, `"failed":0`, `"failed":1`, 1), true},
		{"丢失资产桶", strings.Replace(empty, "asset_a", "asset_b", 1), true},
		{"观测时间缺失", strings.Replace(empty, `"doc_count":0`, `"doc_count":1`, 1), true},
		{"槽数超出窗口", strings.Replace(empty, `"slots":0`, `"slots":3`, 1), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			es := &Elasticsearch{API: esapi.New(discoveryTransport(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tt.body)), Header: http.Header{}}, nil
			}))}
			member := coverageMember{Asset: analytics.CoverageAsset{ID: "asset_a"}}
			quality, err := es.coverageBatch(t.Context(), "tenant_a", flowMetricsIndex+"*", coverageTerm("tenant_id", "tenant_a"), []*coverageMember{&member}, true, true, window)
			if errors.Is(err, analytics.ErrIncomplete) != tt.failed || quality.complete || member.Asset.MeterAt != nil {
				t.Fatalf("异常结果被解释为有效观测：%+v %v", quality, err)
			}
		})
	}
}
