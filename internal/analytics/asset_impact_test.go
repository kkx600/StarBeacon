package analytics

import (
	"fmt"
	"testing"
	"time"
)

func TestAssetImpactScopeWindowAndPages(t *testing.T) {
	end := time.Now().UTC()
	q := ImpactQuery{CoverageQuery: CoverageQuery{Window: Window{Start: end.Add(-time.Hour), End: end}, Limit: 10}}
	if !q.Normalize(end) || q.Queue != "confirmed" {
		t.Fatal(q)
	}
	var items []ImpactRow
	for i := range 12 {
		items = append(items, ImpactRow{ID: fmt.Sprintf("asset_%02d", i), At: end.Add(-time.Duration(12-i) * time.Minute)})
	}
	first := ImpactResults(q, CoverageScope{Group: "group"}, items, nil, 1)
	q.Page, q.Snapshot = 2, first.Snapshot
	if !q.Normalize(end) {
		t.Fatal(q)
	}
	next := ImpactResults(q, first.Scope, items, nil, 1)
	if first.Snapshot != next.Snapshot || len(next.Items) != 2 || next.Items[0].ID != "asset_01" || first.Confirmed != 12 {
		t.Fatal(next)
	}
	q.Queue = "pending"
	if page := ImpactResults(q, first.Scope, items, nil, 1); page.Snapshot != first.Snapshot || page.Items == nil || len(page.Items) != 0 {
		t.Fatal(page)
	}
	if ImpactResults(q, CoverageScope{Group: "other"}, items, nil, 1).Snapshot == first.Snapshot {
		t.Fatal("回执跨组")
	}
	q.Queue = "other"
	if q.Normalize(end) {
		t.Fatal("未知队列")
	}
	q.Queue = "confirmed"
	q.Snapshot = ""
	if q.Normalize(end) {
		t.Fatal("翻页未固定快照")
	}
}
