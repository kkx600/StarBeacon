//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/accounts"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestIncidentWorkflowProjectSearchAssignmentAndKnowledge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, foreignTenant := store.RandomID("it_workflow_"), store.RandomID("it_workflow_")
	password := store.Token()
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "案件闭环夹具", tenant, password, "admin"))
	require(t, admin.Bootstrap(ctx, f.Owner, foreignTenant, "另一租户夹具", foreignTenant, password, "admin"))
	adminUser, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	active, access := true, true
	member, err := f.Runtime.CreateUser(ctx, adminUser, "grant_investigator", accounts.Create{
		Username: tenant + "_investigator", Password: password, Role: "viewer", Active: &active, IncidentAccess: &access,
	})
	require(t, err)
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "案件闭环夹具", tenant+"_viewer", password, "viewer"))
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	t.Cleanup(func() {
		deleteTenantEvents(t, es, tenant)
		deleteTenantEvents(t, es, foreignTenant)
	})

	now := time.Now().UTC().Truncate(time.Microsecond)
	index := sharedEventIndex(t, "alerts", now.Format("2006-01-02"))
	require(t, es.EnsureIndex(ctx, index, now.Format("2006-01-02")))
	makeAlert := func(scope, ip string, offset time.Duration) model.Alert {
		alert := model.Alert{EventID: store.RandomID("event_flow_"), TenantID: scope, SensorID: "sensor_fixture", Timestamp: now.Add(offset),
			ReceivedAt: now.Add(offset), ObservedAt: now.Add(offset), SchemaVersion: "alert.v1", Severity: "high",
			RawSHA256: control.Digest([]byte(scope + ip)), Source: model.Endpoint{IP: ip}}
		alert.Event.Kind, alert.Event.Original, alert.Rule.ID = "alert", "fixture evidence", "100001"
		return alert
	}
	older := makeAlert(tenant, "192.0.2.50", -time.Hour)
	newer := makeAlert(tenant, "192.0.2.51", -time.Minute)
	foreignAlert := makeAlert(foreignTenant, "192.0.2.50", -time.Minute)
	for _, err := range es.Bulk(ctx, index, []model.Alert{older, newer, foreignAlert}) {
		require(t, err)
	}
	response, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	_ = response.Body.Close()

	api := &platform.API{DB: f.Runtime, ES: es}
	administrator := authenticatedFaultHTTP(t, ctx, f.Runtime, api, tenant, password)
	investigator := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, member.Username, password)
	viewer := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, tenant+"_viewer", password)
	outside := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, foreignTenant, password)
	viewer.request("GET", "/incidents", "", nil, nil, 403)
	investigator.request("GET", "/users", "", nil, nil, 403)
	investigator.request("GET", "/incidents/workflow-settings", "", nil, nil, 403)

	var settings incident.Settings
	administrator.request("GET", "/incidents/workflow-settings", "", nil, &settings, 200)
	if settings.Revision != 0 || len(settings.Rules) != 0 {
		t.Fatal("未配置的租户自动升级默认未关闭")
	}
	asset := inventory.Asset{Name: "授权验收资产", NetworkDomain: "office", Criticality: "high", Active: true,
		Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{"192.0.2.50"}}}}
	administrator.request("POST", "/inventory/assets", "", map[string]any{"id": "fixture_asset", "expected_revision": 0, "data": asset}, nil, 201)
	settings.Rules = []incident.EscalationRule{{ID: "fixture_rule", Enabled: true, Severity: []string{"high"}, AssetIDs: []string{"fixture_asset"}, OwnerID: member.ID}}
	administrator.request("PUT", "/incidents/workflow-settings", "", settings, nil, 200)
	administrator.request("PUT", "/incidents/workflow-settings", "", settings, nil, 409)

	var assigned struct{ Items []assessment.Record }
	initial, invalid := int64(0), int64(9)
	assign := assessment.BatchAssignment{OwnerID: member.ID, Items: []assessment.AssignmentItem{
		{EventID: older.EventID, SHA256: older.RawSHA256, ExpectedRevision: &initial},
		{EventID: newer.EventID, SHA256: newer.RawSHA256, ExpectedRevision: &invalid},
	}}
	investigator.request("POST", "/alerts/assign", "invalid_batch_revision", assign, nil, 409)
	assign.Items[1].ExpectedRevision = &initial
	investigator.request("POST", "/alerts/assign", "assign_to_investigator", assign, &assigned, 200)
	if len(assigned.Items) != 2 || assigned.Items[0].OwnerID != member.ID || assigned.Items[0].Revision != 1 || assigned.Items[0].Spec.Verdict != "unreviewed" {
		t.Fatalf("批量分派覆盖研判或返回不完整：%+v", assigned)
	}
	investigator.request("POST", "/alerts/assign", "assign_to_investigator", assign, &assigned, 200)
	reused := assign
	reused.Items = assign.Items[1:]
	investigator.request("POST", "/alerts/assign", "assign_to_investigator", reused, nil, 409)

	spec := assessment.Spec{Status: "investigating", Verdict: "suspicious", Outcome: "unknown", Note: "核查授权测试事件", Evidence: []string{}}
	path := "/alerts/" + older.EventID + "/assessment?sha256=" + older.RawSHA256
	var reviewed assessment.Record
	investigator.request("POST", path, "initial_review", assessment.Change{ExpectedRevision: 1, Spec: spec}, &reviewed, 200)
	if reviewed.IncidentID != "" {
		t.Fatal("可疑告警触发了自动建案")
	}
	spec.Verdict = "confirmed"
	confirmed := assessment.Change{ExpectedRevision: 2, Spec: spec}
	investigator.request("POST", path, "confirm_matched_alert", confirmed, &reviewed, 200)
	if reviewed.IncidentID == "" || reviewed.Revision != 3 {
		t.Fatal("启用规则漏掉已确认且在资产范围内的告警", reviewed)
	}
	incidentID := reviewed.IncidentID
	investigator.request("POST", path, "confirm_matched_alert", confirmed, &reviewed, 200)
	if reviewed.IncidentID != incidentID {
		t.Fatal("重试生成了另一个事件", reviewed)
	}
	var record incident.Record
	casePath := "/incidents/" + incidentID
	investigator.request("GET", casePath, "", nil, &record, 200)
	outside.request("GET", casePath+"/timeline", "", nil, nil, 404)
	if record.Automatic == nil || record.Automatic.RuleID != "fixture_rule" || record.Spec.OwnerID != member.ID ||
		len(record.Spec.AssetIDs) != 1 || record.Spec.AssetIDs[0] != "fixture_asset" {
		t.Fatalf("自动建案的来源、资产或分派丢失：%+v", record)
	}

	query := model.SearchRequest{Start: now.Add(-2 * time.Hour), End: now.Add(time.Minute), PageSize: 1, AssessmentVerdict: "confirmed", IncludeWorkflow: true}
	var search model.SearchResult
	investigator.request("POST", "/alerts/search", "", query, &search, 200)
	if search.Total != 1 || len(search.Items) != 1 || search.Items[0].EventID != older.EventID ||
		search.Items[0].Workflow == nil || search.Items[0].Workflow.IncidentID != incidentID || search.Items[0].Event.Original != "" {
		t.Fatalf("状态过滤在分页之后生效或原文权限扩大：%+v", search)
	}
	var groups model.AlertGroupPage
	investigator.request("POST", "/alerts/groups", "", map[string]any{"search": query}, &groups, 200)
	if groups.Total != search.Total || len(groups.Items) != 1 || groups.Items[0].Count != search.Total {
		t.Fatalf("聚合未使用完整的研判过滤：%+v", groups)
	}
	checkIncidentWorkflowExport(t, ctx, investigator, query, older.EventID, newer.EventID)
	viewer.request("POST", "/alerts/search", "", query, nil, 403)
	outside.request("POST", "/alerts/search", "", query, &search, 200)
	if search.Total != 0 {
		t.Fatal("状态投影串租户")
	}
	query.AssessmentVerdict = "unreviewed"
	investigator.request("POST", "/alerts/search", "", query, &search, 200)
	if search.Total != 1 || len(search.Items) != 1 || search.Items[0].EventID != newer.EventID {
		t.Fatal("待研判条件未正确排除已处理告警")
	}

	closed := record.Spec
	closed.Status = "closed"
	closed.Closure = &incident.Closure{Reason: "resolved", RootCause: "组件版本过期", Impact: "测试边界", Remediation: "完成更新",
		Verification: "授权夹具验证", Evidence: []string{"受控复测"}, Residual: []incident.ResidualAction{
			{Title: "复查部署基线", OwnerID: member.ID, DueAt: now.Add(time.Hour)},
		}}
	investigator.request("POST", casePath, "close_with_residual", incident.Change{ExpectedRevision: 1, Spec: closed, Note: "记录结案材料", AddAlerts: []incident.AlertRef{}}, &record, 200)
	if record.Spec.Closure == nil || len(record.Spec.Closure.Residual) != 1 {
		t.Fatal("结案遗留安排未保存")
	}
	postmortemPath := casePath + "/postmortem"
	draft := incident.PostmortemInput{Action: "save", Content: &incident.Knowledge{Title: "核对升级前后的证据", Lesson: "复测应独立记录", Actions: "把校验纳入变更流程"}}
	investigator.request("POST", postmortemPath, "prepare_lesson", draft, nil, 200)
	investigator.request("POST", postmortemPath, "submit_lesson", incident.PostmortemInput{Action: "submit", Revision: 1, Redacted: true}, nil, 200)
	approval := incident.PostmortemInput{Action: "approve", Revision: 2, Redacted: true}
	investigator.request("POST", postmortemPath, "self_review_denied", approval, nil, 403)
	var lessons incident.KnowledgePage
	investigator.request("GET", "/incidents/knowledge", "", nil, &lessons, 200)
	if len(lessons.Items) != 0 {
		t.Fatal("待复核的草稿出现在已发布知识中")
	}
	administrator.request("POST", postmortemPath, "review_redacted_lesson", approval, nil, 200)
	investigator.request("GET", "/incidents/knowledge", "", nil, &lessons, 200)
	if len(lessons.Items) != 1 || lessons.Items[0].Content.Title != draft.Content.Title {
		t.Fatal("独立审核后的知识条目未发布")
	}
	var timeline incident.TimelinePage
	investigator.request("GET", casePath+"/timeline?limit=10", "", nil, &timeline, 200)
	kinds := map[string]bool{}
	for _, event := range timeline.Items {
		kinds[event.Kind] = true
	}
	for _, kind := range []string{"alert", "assessment", "assignment", "automatic_case", "case_revision", "postmortem"} {
		if !kinds[kind] {
			t.Fatalf("统一时间线缺少 %s：%+v", kind, timeline)
		}
	}
	var metrics incident.Metrics
	investigator.request("POST", "/incidents/response-metrics", "", incident.MetricsQuery{Start: query.Start, End: query.End}, &metrics, 200)
	if metrics.Funnel != (incident.Funnel{Ingested: 2, Reviewed: 1, Confirmed: 1, Escalated: 1, Closed: 1}) ||
		metrics.Triage.Samples != 1 || metrics.Triage.Pending != 1 || metrics.Closure.Samples != 1 ||
		metrics.Triage.P95 == nil || metrics.Device.Authorized != 0 || metrics.Device.P50 != nil {
		t.Fatalf("漏斗、SLA 起止点、缺失数据或设备计数不一致：%+v", metrics)
	}
	revoked := false
	_, err = f.Runtime.ChangeUser(ctx, adminUser, member.ID, "revoke_investigation", accounts.Change{
		ExpectedRevision: member.Revision, Role: "viewer", Active: &active, IncidentAccess: &revoked,
	})
	require(t, err)
	investigator.request("GET", casePath, "", nil, nil, 401)
}

func checkIncidentWorkflowExport(t *testing.T, ctx context.Context, client *liveHTTP, query model.SearchRequest, included, excluded string) {
	t.Helper()
	raw, err := json.Marshal(query)
	require(t, err)
	req, err := http.NewRequestWithContext(ctx, "POST", client.origin+client.prefix+"/alerts/export", bytes.NewReader(raw))
	require(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", client.origin)
	req.Header.Set("X-CSRF-Token", client.csrf)
	response, err := client.client.Do(req)
	require(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 16384))
	require(t, err)
	if response.StatusCode != 200 || response.Header.Get("X-Export-Rows") != "1" ||
		!strings.Contains(string(body), included) || strings.Contains(string(body), excluded) {
		t.Fatalf("导出与筛选结果不一致，状态 %d，行数 %s：%s", response.StatusCode, response.Header.Get("X-Export-Rows"), body)
	}
}
