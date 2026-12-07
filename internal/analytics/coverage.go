package analytics

import (
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
)

// CoverageDefinition 固定分母、可用的两种流量证据以及缺测口径。
const CoverageDefinition = "asset-monitoring.v1"

type CoverageQuery struct {
	Window
	OrganizationID string `json:"organization_id,omitempty"`
	NetworkDomain  string `json:"network_domain,omitempty"`
	Page           int    `json:"page,omitempty"`
	Limit          int    `json:"limit,omitempty"`
	Snapshot       string `json:"snapshot,omitempty"`
}

func (q *CoverageQuery) Normalize(now time.Time) bool {
	return q.Window.normalizePage(now, &q.Page, &q.Limit, q.Snapshot) &&
		(q.OrganizationID == "" || contract.ValidID(q.OrganizationID)) &&
		utf8.ValidString(q.NetworkDomain) && utf8.RuneCountInString(q.NetworkDomain) <= 128 &&
		strings.TrimSpace(q.NetworkDomain) == q.NetworkDomain && strings.IndexFunc(q.NetworkDomain, unicode.IsControl) < 0
}

func (w *Window) normalizePage(now time.Time, page, limit *int, snapshot string) bool {
	if *page == 0 {
		*page = 1
	}
	if *limit == 0 {
		*limit = 20
	}
	w.Start, w.End = w.Start.UTC(), w.End.UTC()
	return w.Validate() == nil && w.Start.Year() >= 2000 && !w.End.After(now) &&
		*page >= 1 && *page <= 21474836 && slices.Contains([]int{10, 20, 50, 100}, *limit) &&
		(*page == 1 || snapshot != "") && (snapshot == "" || assessment.ValidDigest(snapshot))
}

type CoverageAsset struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	OrganizationID string     `json:"organization_id"`
	Domain         string     `json:"network_domain"`
	State          string     `json:"state"`
	MirrorAt       *time.Time `json:"mirror_at"`
	MeterAt        *time.Time `json:"meter_at"`
	Watermark      *time.Time `json:"watermark"`
}

type CoverageScope struct {
	Tenant       string `json:"tenant_id"`
	Group        string `json:"asset_group_id"`
	Organization string `json:"organization_id"`
	Domain       string `json:"network_domain"`
}

type CoveragePage struct {
	Definition string          `json:"definition"`
	Window     Window          `json:"window"`
	Scope      CoverageScope   `json:"scope"`
	Snapshot   string          `json:"snapshot"`
	Watermark  *time.Time      `json:"watermark"`
	Total      int             `json:"total"`
	Observed   int             `json:"observed"`
	Unseen     int             `json:"unseen"`
	Unknown    int             `json:"unknown"`
	Page       int             `json:"page"`
	Limit      int             `json:"limit"`
	Items      []CoverageAsset `json:"items"`
}
