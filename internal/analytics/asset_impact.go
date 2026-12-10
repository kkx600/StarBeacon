// 受影响关键资产按实际影响发生时间统计，明细与计数使用同一授权窗口。
package analytics

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
)

const AssetImpactDefinition = "critical-asset-impact.v2"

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

func sortImpact(rows []ImpactRow) {
	slices.SortFunc(rows, func(a, b ImpactRow) int {
		if n := b.At.Compare(a.At); n != 0 {
			return n
		}
		return cmp.Compare(a.ID, b.ID)
	})
}

// 明细按最近一次可核实的依据排序，翻页和切换队列都固定两类明细的同一快照。
func ImpactResults(q ImpactQuery, scope CoverageScope, confirmed, pending []ImpactRow, without int) ImpactPage {
	sortImpact(confirmed)
	sortImpact(pending)
	b, _ := json.Marshal([]any{AssetImpactDefinition, q.Window, scope, confirmed, pending, without})
	items := confirmed
	if q.Queue == "pending" {
		items = pending
	}
	offset := min((q.Page-1)*q.Limit, len(items))
	return ImpactPage{Definition: AssetImpactDefinition, Window: q.Window, Scope: scope, Queue: q.Queue, Confirmed: len(confirmed), Pending: len(pending), WithoutEvidence: without, Snapshot: control.Digest(b), Page: q.Page, Limit: q.Limit, Items: append([]ImpactRow{}, items[offset:min(offset+q.Limit, len(items))]...)}
}

// 报告涵盖统计期内各重要性的登记资产。摘要绑定完整明细、统计期和读者范围。
const ReportAssetImpactDefinition = "report-asset-impact.v2"
const ReportAssetSampleLimit = 5

type ImpactDetails struct {
	ConfirmedAssets []ImpactRow `json:"confirmed_assets,omitempty"`
	RelatedAssets   []ImpactRow `json:"related_assets,omitempty"`
}

type ReportAssetImpact struct {
	Definition string `json:"definition"`
	Snapshot   string `json:"snapshot"`
	Incomplete bool   `json:"incomplete"`
	Confirmed  int    `json:"confirmed"`
	Related    int    `json:"related"`
	ImpactDetails
}

func FreezeReportAssetImpact(w Window, scope CoverageScope, confirmed, related []ImpactRow, incomplete bool) *ReportAssetImpact {
	r := &ReportAssetImpact{Definition: ReportAssetImpactDefinition, Incomplete: incomplete}
	if !incomplete {
		sortImpact(confirmed)
		sortImpact(related)
		r.Confirmed, r.Related = len(confirmed), len(related)
		r.ImpactDetails = ImpactDetails{ConfirmedAssets: confirmed, RelatedAssets: related}
	}
	r.Snapshot = r.digest(w, scope, r.Definition)
	return r
}

func (r ReportAssetImpact) digest(w Window, scope CoverageScope, definition string) string {
	b, _ := json.Marshal([]any{definition, w, scope, r.Incomplete, r.ImpactDetails})
	return control.Digest(b)
}

// 仅变更口径版本号不会产生补录草稿，和旧快照比较时沿用它的摘要格式。
func (r ReportAssetImpact) MatchesSnapshot(w Window, scope CoverageScope, previous string) bool {
	return r.Snapshot == previous || r.digest(w, scope, "report-asset-impact.v1") == previous
}

func (r ReportAssetImpact) Printable() ReportAssetImpact {
	r.ConfirmedAssets = r.ConfirmedAssets[:min(len(r.ConfirmedAssets), ReportAssetSampleLimit)]
	r.RelatedAssets = r.RelatedAssets[:min(len(r.RelatedAssets), ReportAssetSampleLimit)]
	return r
}
