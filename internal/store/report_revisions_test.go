package store

import (
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
)

func TestReportRevisionKeepsCalendarAndDropsPaidAuthorization(t *testing.T) {
	// 柏林十月跨夏令时回拨。重算须保留原月报的两个窗口、标题口径和所有者的付费选择。
	now := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	original, err := (assistant.Request{Kind: "monthly", Period: "2026-10-15", Timezone: "Europe/Berlin", ProviderID: "provider_test", ProviderRevision: 3, AllowContext: true}).Normalize(now)
	if err != nil {
		t.Fatal(err)
	}
	stats := statisticsRequest(original)
	if stats.ProviderID != "" || stats.ProviderRevision != 0 || stats.AllowContext || !original.AllowContext ||
		stats.Period != "2026-10-01" || stats.Window != original.Window || stats.Timezone != original.Timezone || stats.Kind != original.Kind {
		t.Fatal("补算变更了原周期或带入了付费授权")
	}
	windows := assistant.Windows(stats.Window)
	if len(windows) != 2 {
		t.Fatal("未跨两个统计分段")
	}
	e := assistant.Evidence{Window: stats.Window, Segments: []analytics.Snapshot{
		{Window: windows[0], AlertProgress: &analytics.AlertProgress{State: "complete", Expected: 1, Confirmed: 1}},
		{Window: windows[1]},
	}}
	if e.AlertsComplete() {
		t.Fatal("缺少历史回执的分段被计为完整")
	}
	e.Segments[1].AlertProgress = &analytics.AlertProgress{State: "pending", Expected: 1}
	if e.AlertsComplete() {
		t.Fatal("尚未对账的分段被计为完整")
	}
	e.Segments[1].AlertProgress = &analytics.AlertProgress{State: "complete", Expected: 1, Confirmed: 1}
	if !e.AlertsComplete() {
		t.Fatal("两段齐全时没有进入补算")
	}
}

func TestReportRevisionCoalescesVerifiedChanges(t *testing.T) {
	window := analytics.Window{Start: time.Unix(10, 0).UTC(), End: time.Unix(20, 0).UTC()}
	scope := analytics.CoverageScope{Tenant: "tenant"}
	fact := analytics.FreezeReportAssetImpact(window, scope, []analytics.ImpactRow{{ID: "asset", At: window.Start}}, nil, false)
	e := assistant.Evidence{Window: window, Segments: []analytics.Snapshot{{Window: window, AlertProgress: &analytics.AlertProgress{State: "complete", Confirmed: 1, Expected: 1}}},
		ReportRisks: []analytics.ReportRiskProjection{{Audience: "admin", Risk: analytics.RiskSnapshot{Scope: scope}, Impact: fact}}}
	check := ReportRevisionCheck{AwaitingAlerts: true, CheckImpact: true}
	if why, retry, err := check.reason(e); err != nil || retry || why != "alerts_assets" {
		t.Fatal("同轮两个变化必须合并", why, retry, err)
	}
	check.ImpactSnapshot = fact.Snapshot
	if why, _, err := check.reason(e); err != nil || why != "alerts" {
		t.Fatal("相同影响不触发补录", why, err)
	}
	fact.Incomplete = true
	if why, retry, err := check.reason(e); err != nil || why != "alerts" || !retry {
		t.Fatal("资产历史缺口应继续等候，不阻塞已核实的告警", why, retry, err)
	}
}
