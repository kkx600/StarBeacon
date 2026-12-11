package analytics

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
)

const IncidentRiskDefinition = "soc-incident-risk.v1"

type RiskQuery struct {
	CoverageQuery
	Criticality string `json:"criticality,omitempty"`
	Queue       string `json:"queue,omitempty"`
}

func (q *RiskQuery) Normalize(now time.Time) bool {
	if q.Queue == "" {
		q.Queue = "high"
	}
	return q.CoverageQuery.Normalize(now) && slices.Contains([]string{"", "low", "normal", "high", "critical"}, q.Criticality) &&
		(q.Queue == "high" || q.Queue == "uncertain")
}

type RiskFactor struct {
	Key        string   `json:"key"`
	Weight     int      `json:"weight"`
	Lower      int      `json:"lower"`
	Upper      int      `json:"upper"`
	Reason     string   `json:"reason"`
	References []string `json:"references"`
}

type RiskInput struct {
	Lower, Upper int
	Reason       string
	References   []string
}

type RiskRow struct {
	ID       string       `json:"id"`
	Revision int64        `json:"incident_revision,omitempty"`
	Lower    int          `json:"lower"`
	Upper    int          `json:"upper"`
	Factors  []RiskFactor `json:"factors"`
	Receipt  string       `json:"receipt"`
}

type RiskPage struct {
	Definition        string         `json:"definition"`
	Window            Window         `json:"window"`
	Scope             CoverageScope  `json:"scope"`
	Criticality       string         `json:"criticality"`
	Queue             string         `json:"queue"`
	High              int            `json:"high"`
	Uncertain         int            `json:"uncertain"`
	HistoryIncomplete bool           `json:"history_incomplete"`
	AlertProgress     *AlertProgress `json:"alert_progress,omitempty"`
	Snapshot          string         `json:"snapshot"`
	Page              int            `json:"page"`
	Limit             int            `json:"limit"`
	Items             []RiskRow      `json:"items"`
}

func ScoreIncident(id string, revision int64, inputs [6]RiskInput, scope CoverageScope, criticality string, cutoff time.Time) RiskRow {
	row := RiskRow{ID: id, Revision: revision}
	for i, spec := range []struct {
		key    string
		weight int
	}{
		{"detection", 25}, {"asset", 25}, {"behavior", 20}, {"intelligence", 10}, {"evidence", 10}, {"response", 10},
	} {
		input := inputs[i]
		refs := append([]string{}, input.References...)
		slices.Sort(refs)
		row.Factors = append(row.Factors, RiskFactor{spec.key, spec.weight, input.Lower, input.Upper, input.Reason, slices.Compact(refs)})
		row.Lower += input.Lower * spec.weight
		row.Upper += input.Upper * spec.weight
	}
	row.Lower /= 100
	row.Upper /= 100
	b, _ := json.Marshal([]any{IncidentRiskDefinition, scope, criticality, cutoff, row})
	row.Receipt = control.Digest(b)
	return row
}

// RiskSnapshot 保存生成时所有授权事件的评分，包括没有进入两个待处理队列的事件。
type RiskSnapshot struct {
	Definition        string         `json:"definition"`
	Window            Window         `json:"window"`
	Scope             CoverageScope  `json:"scope"`
	High              int            `json:"high"`
	Uncertain         int            `json:"uncertain"`
	HistoryIncomplete bool           `json:"history_incomplete"`
	AlertProgress     *AlertProgress `json:"alert_progress,omitempty"`
	Snapshot          string         `json:"snapshot"`
	Items             []RiskRow      `json:"items"`
}

type ReportRiskProjection struct {
	Audience       string
	Members        []string
	Risk           RiskSnapshot
	Impact         *ReportAssetImpact
	SourceProgress []ReportSourceProgress
}

const ReportRiskLimit = 20

func FreezeIncidentRisk(q RiskQuery, scope CoverageScope, rows []RiskRow, incomplete bool, progress *AlertProgress) RiskSnapshot {
	p := RiskSnapshot{Definition: IncidentRiskDefinition, Window: q.Window, Scope: scope, HistoryIncomplete: incomplete, AlertProgress: progress, Items: rows}
	slices.SortFunc(rows, func(a, b RiskRow) int {
		return cmp.Or(cmp.Compare(b.Lower, a.Lower), cmp.Compare(b.Upper, a.Upper), cmp.Compare(a.ID, b.ID))
	})
	var receipts []string
	for _, r := range rows {
		if r.Upper < 80 {
			continue
		}
		receipts = append(receipts, r.Receipt)
		if r.Lower >= 80 {
			p.High++
		} else {
			p.Uncertain++
		}
	}
	// 日常交付心跳不会重排队列。来源送齐或重新出现缺口时，旧分页必须重新核对。
	b, _ := json.Marshal([]any{p.Definition, p.Window, scope, q.Criticality, incomplete, p.CountsComplete(), receipts})
	p.Snapshot = control.Digest(b)
	return p
}

func (s RiskSnapshot) CountsComplete() bool {
	return s.Scope.Group == "" && !s.HistoryIncomplete && s.AlertProgress.Complete()
}

// 两个队列共享授权评分和完整性摘要。
func (s RiskSnapshot) Page(q RiskQuery) RiskPage {
	p := RiskPage{Definition: s.Definition, Window: s.Window, Scope: s.Scope, Criticality: q.Criticality, Queue: q.Queue,
		High: s.High, Uncertain: s.Uncertain, HistoryIncomplete: s.HistoryIncomplete, AlertProgress: s.AlertProgress, Snapshot: s.Snapshot, Page: q.Page, Limit: q.Limit, Items: []RiskRow{}}
	for _, r := range s.Items {
		if r.Upper >= 80 && (r.Lower >= 80) == (q.Queue == "high") {
			p.Items = append(p.Items, r)
		}
	}
	start := min(len(p.Items), (q.Page-1)*q.Limit)
	p.Items = p.Items[start:min(len(p.Items), start+q.Limit)]
	return p
}

func IncidentRiskPage(q RiskQuery, scope CoverageScope, rows []RiskRow, incomplete bool) RiskPage {
	return FreezeIncidentRisk(q, scope, rows, incomplete, nil).Page(q)
}
