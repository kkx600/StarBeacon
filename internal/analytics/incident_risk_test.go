package analytics

import (
	"encoding/json"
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
	p := FreezeIncidentRisk(q, scope, rows, false, nil).Page(q)
	q.Queue = "uncertain"
	u := FreezeIncidentRisk(q, scope, rows, false, nil).Page(q)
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

func TestRiskSourceProgressPreservesScoresAndLegacyReports(t *testing.T) {
	end := time.Now().UTC()
	q := RiskQuery{CoverageQuery: CoverageQuery{Window: Window{Start: end.Add(-time.Hour), End: end}}}
	scope := CoverageScope{Tenant: "tenant_a"}
	var inputs [6]RiskInput
	for i := range inputs {
		inputs[i] = RiskInput{Lower: 75, Upper: 100, Reason: "待核实"}
	}
	row := ScoreIncident("case_a", 1, inputs, scope, "", end)
	sealed := &AlertProgress{State: "complete", Confirmed: 1, Expected: 1}
	before := FreezeIncidentRisk(q, scope, []RiskRow{row}, false, &AlertProgress{State: "pending", Expected: 1})
	after := FreezeIncidentRisk(q, scope, []RiskRow{row}, false, sealed)
	gap := FreezeIncidentRisk(q, scope, []RiskRow{row}, true, sealed)
	if before.CountsComplete() || !after.CountsComplete() || gap.CountsComplete() || before.Snapshot == after.Snapshot || before.Uncertain != 1 || after.Uncertain != 1 || before.Items[0].Receipt != after.Items[0].Receipt {
		t.Fatal("来源回执改变了事件评分，或历史缺口被误计为完整", before, after, gap)
	}
	var legacy RiskSnapshot
	if err := json.Unmarshal([]byte(`{"high":3,"uncertain":2,"history_incomplete":false}`), &legacy); err != nil || legacy.CountsComplete() || legacy.High != 3 || legacy.Uncertain != 2 {
		t.Fatal("旧报告的数量和已观测口径未保留", legacy, err)
	}
}
