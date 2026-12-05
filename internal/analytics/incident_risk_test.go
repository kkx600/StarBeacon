package analytics

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIncidentRiskPublishedExamplesAndQueueBoundaries(t *testing.T) {
	end := time.Now().UTC()
	scope := CoverageScope{Tenant: "tenant_a", Group: "group_a"}
	q := RiskQuery{CoverageQuery: CoverageQuery{Window: Window{Start: end.Add(-time.Hour), End: end}}}
	if !q.Normalize(end) || q.Queue != "high" {
		t.Fatal(q)
	}
	cases := []struct{ severity, intelLo, intelHi, lo, hi int }{{100, 50, 50, 85, 85}, {100, 0, 100, 80, 90}, {75, 0, 100, 73, 83}}
	var rows []RiskRow
	for i, v := range cases {
		var inputs [6]RiskInput
		for j, n := range []int{v.severity, 100, 75, v.intelLo, 75, 75} {
			inputs[j] = RiskInput{Lower: n, Upper: n, References: []string{"b", "a", "a"}}
		}
		inputs[3].Upper = v.intelHi
		r := ScoreIncident(string(rune('a'+i)), 0, inputs, scope, "", end)
		if r.Lower != v.lo || r.Upper != v.hi || len(r.Factors) != 6 || !slices.Equal(r.Factors[0].References, []string{"a", "b"}) {
			t.Fatal(r)
		}
		rows = append(rows, r)
	}
	p := IncidentRiskPage(q, scope, rows, false)
	q.Queue = "uncertain"
	u := IncidentRiskPage(q, scope, rows, false)
	if p.High != 2 || p.Uncertain != 1 || len(p.Items) != 2 || p.Items[0].Lower != 85 || u.Snapshot != p.Snapshot || len(u.Items) != 1 || u.Items[0].Lower != 73 {
		t.Fatal(p, u)
	}
	q.Queue = "all"
	if q.Normalize(end) {
		t.Fatal("接受了未定义队列")
	}
	q.Queue = "high"
	q.Criticality = "foo"
	if q.Normalize(end) {
		t.Fatal("接受了无效重要性")
	}
	q.Criticality = ""
	q.Page = 2
	if q.Normalize(end) {
		t.Fatal("翻页未固定快照")
	}
	q.Snapshot = strings.Repeat("a", 64)
	if !q.Normalize(end) {
		t.Fatal(q)
	}
}
