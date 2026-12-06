// 受影响关键资产按实际影响发生时间统计，明细与计数使用同一授权窗口。
package analytics

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
)

const AssetImpactDefinition = "critical-asset-impact.v1"

type ImpactQuery struct {
	CoverageQuery
	Queue string `json:"queue,omitempty"`
}

func (q *ImpactQuery) Normalize(now time.Time) bool {
	if q.Queue == "" {
		q.Queue = "confirmed"
	}
	return q.CoverageQuery.Normalize(now) && (q.Queue == "confirmed" || q.Queue == "pending")
}

type ImpactRow struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Organization string    `json:"organization_id"`
	Domain       string    `json:"network_domain"`
	At           time.Time `json:"occurred_at"`
	Basis        string    `json:"basis"`
	References   []string  `json:"references"`
}

type ImpactPage struct {
	Definition      string        `json:"definition"`
	Window          Window        `json:"window"`
	Scope           CoverageScope `json:"scope"`
	Queue           string        `json:"queue"`
	Confirmed       int           `json:"confirmed"`
	Pending         int           `json:"pending"`
	WithoutEvidence int           `json:"without_evidence"`
	Snapshot        string        `json:"snapshot"`
	Page            int           `json:"page"`
	Limit           int           `json:"limit"`
	Items           []ImpactRow   `json:"items"`
}

// 明细按最近一次可核实的依据排序，翻页和切换队列都固定两类明细的同一快照。
func ImpactResults(q ImpactQuery, scope CoverageScope, confirmed, pending []ImpactRow, without int) ImpactPage {
	for _, rows := range [][]ImpactRow{confirmed, pending} {
		slices.SortFunc(rows, func(a, b ImpactRow) int {
			if n := b.At.Compare(a.At); n != 0 {
				return n
			}
			return cmp.Compare(a.ID, b.ID)
		})
	}
	b, _ := json.Marshal([]any{AssetImpactDefinition, q.Window, scope, confirmed, pending, without})
	items := confirmed
	if q.Queue == "pending" {
		items = pending
	}
	offset := min((q.Page-1)*q.Limit, len(items))
	return ImpactPage{Definition: AssetImpactDefinition, Window: q.Window, Scope: scope, Queue: q.Queue, Confirmed: len(confirmed), Pending: len(pending), WithoutEvidence: without, Snapshot: control.Digest(b), Page: q.Page, Limit: q.Limit, Items: append([]ImpactRow{}, items[offset:min(offset+q.Limit, len(items))]...)}
}
