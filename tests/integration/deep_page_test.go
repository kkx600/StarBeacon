//go:build integration

package integration

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 26,000 条告警中有 12,000 条落在同一毫秒。任意一页都须与完整排序后的同一段完全一致。
func TestSearchPagesBeyondTenThousandRecords(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	tenant := store.RandomID("it_deep_page_")
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	const total, burst = 26_000, 12_000
	end := time.Now().UTC().Truncate(time.Hour)
	start := end.Add(-time.Hour)
	index := sharedEventIndex(t, "alerts", start.Format("2006-01-02"))
	require(t, es.EnsureIndex(ctx, index, start.Format("2006-01-02")))
	items := make([]model.Alert, total)
	prefix := store.RandomID("deep_")[:20]
	for i := range items {
		at := start.Add(time.Duration(i) * 137 * time.Millisecond).Add(time.Duration(i%7) * 311 * time.Microsecond)
		if i >= 9_000 && i < 9_000+burst {
			at = start.Add(20 * time.Minute)
		}
		item := model.Alert{SchemaVersion: "alert.v1", EventID: fmt.Sprintf("%s_%05d", prefix, i), TenantID: tenant, SensorID: "sensor_deep", Timestamp: at, ObservedAt: at, ReceivedAt: at,
			RawSHA256: control.Digest([]byte("deep")), Severity: "low"}
		item.Event.Kind, item.Event.Dataset, item.Rule.ID, item.Network.Protocol = "alert", "suricata.alert", "1000001", "http"
		items[i] = item
	}
	for batch := range slices.Chunk(items, 1000) {
		for _, err := range es.Bulk(ctx, index, batch) {
			require(t, err)
		}
	}
	refresh, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	require(t, refresh.Body.Close())
	slices.SortFunc(items, func(a, b model.Alert) int {
		if c := b.Timestamp.Compare(a.Timestamp); c != 0 {
			return c
		}
		return strings.Compare(a.EventID, b.EventID)
	})
	for _, tc := range []struct{ page, size int }{{1, 100}, {100, 100}, {101, 100}, {137, 100}, {150, 100}, {199, 100}, {207, 100}, {260, 100}, {261, 100}, {501, 20}, {1300, 20}, {700, 20}, {2600, 10}, {90_000, 100}} {
		began := time.Now()
		page, err := es.Search(ctx, tenant, model.SearchRequest{Start: start, End: end, Page: tc.page, PageSize: tc.size})
		require(t, err)
		from := min((tc.page-1)*tc.size, total)
		want := items[from:min(from+tc.size, total)]
		if page.Total != total || page.Page != tc.page || len(page.Items) != len(want) {
			t.Fatal("页内条数或总数不正确", tc, page.Total, len(page.Items), len(want))
		}
		for i := range want {
			if page.Items[i].EventID != want[i].EventID {
				t.Fatal("页内容与完整排序不一致", tc, i, page.Items[i].EventID, want[i].EventID)
			}
		}
		t.Logf("第 %d 页，每页 %d 条：%d 毫秒", tc.page, tc.size, time.Since(began).Milliseconds())
	}
	if _, err := es.Search(ctx, tenant, model.SearchRequest{Start: start, End: end, Page: 1 << 40, PageSize: 100}); err == nil {
		t.Fatal("接受了会溢出的页码")
	}
	data, count, err := es.ExportEvents(ctx, tenant, "alerts", model.TrafficSearchRequest{SearchRequest: model.SearchRequest{Start: start, End: end}}, func(context.Context) error { return nil })
	require(t, err)
	if count != total || strings.Count(string(data), "\r\n") != total+1 {
		t.Fatal("超过 1 万条时导出不完整", count)
	}
}
