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

func TestReportImpactFreezesAllAssetsBeforeSampling(t *testing.T) {
	end := time.Now().UTC()
	w := Window{Start: end.Add(-30 * 24 * time.Hour), End: end}
	scope := CoverageScope{Group: "north"}
	var rows []ImpactRow
	for i := range ReportAssetSampleLimit + 2 {
		rows = append(rows, ImpactRow{ID: fmt.Sprint(i), At: w.Start.Add(time.Duration(i) * time.Hour)})
	}
	r := FreezeReportAssetImpact(w, scope, nil, rows, false)
	p := r.Printable()
	if r.Related != 7 || len(r.RelatedAssets) != 7 || len(p.RelatedAssets) != 5 || p.RelatedAssets[0].ID != "6" || r.Snapshot != p.Snapshot {
		t.Fatal("打印例项改变了冻结总数或排序")
	}
	rows[6].References = []string{"新增末项证据"}
	if FreezeReportAssetImpact(w, scope, nil, rows, false).Snapshot == r.Snapshot {
		t.Fatal("没有绑定打印范围之外的证据")
	}
	gap := FreezeReportAssetImpact(w, scope, nil, rows, true)
	if !gap.Incomplete || len(gap.RelatedAssets) != 0 || gap.Snapshot == FreezeReportAssetImpact(w, scope, nil, nil, false).Snapshot {
		t.Fatal("历史缺测与已核实的空清单混淆")
	}
}
