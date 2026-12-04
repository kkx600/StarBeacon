package analytics

import (
	"strings"
	"testing"
	"time"
)

func TestCoverageWindowScopeAndPaging(t *testing.T) {
	end := time.Now().UTC().Truncate(time.Second)
	window := Window{Start: end.Add(-24 * time.Hour), End: end}
	q := CoverageQuery{Window: window}
	if !q.Normalize(end) || q.Limit != 20 || q.Page != 1 {
		t.Fatal("默认分页无效", q)
	}
	for _, q := range []CoverageQuery{
		{Window: Window{Start: window.Start, End: end.Add(time.Second)}}, {Window: window, OrganizationID: "外部组织"},
		{Window: window, NetworkDomain: "外网\n"}, {Window: window, Page: 2}, {Window: window, Page: -1}, {Window: window, Limit: 19},
		{Window: window, Snapshot: "bad"}, {Window: Window{Start: end.Add(-32 * 24 * time.Hour), End: end}},
	} {
		if q.Normalize(end) {
			t.Fatalf("应拒绝覆盖查询：%+v", q)
		}
	}
	q = CoverageQuery{Window: window, Snapshot: strings.Repeat("a", 64), NetworkDomain: "办公网", OrganizationID: "org_a", Page: 2, Limit: 10}
	if !q.Normalize(end) {
		t.Fatal("拒绝有效的同范围下钻")
	}
}
