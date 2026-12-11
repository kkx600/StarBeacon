//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/intelligence"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestIncidentRiskScopedEvidenceCutoffAndReceipt(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	tenant, pw := store.RandomID("risk_"), store.Token()
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "风险评分", tenant, pw, "admin"))
	u, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	api := &platform.API{DB: f.Runtime, ES: es}
	full := authenticatedFaultHTTP(t, ctx, f.Runtime, api, tenant, pw)
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, sql, args...)
		require(t, err)
	}
	end := time.Now().UTC().Truncate(time.Second).Add(-time.Second + 100*time.Millisecond)
	at := end.Add(-time.Hour)
	before := end.Add(-48 * time.Hour)
	digest := strings.Repeat("c", 64)
	var readers []*liveHTTP
	for i, group := range []string{"group_a", "group_b"} {
		exec(`INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data,created_at,updated_at)
		 VALUES($1,'groups',$2,$2,1,true,jsonb_build_object('name',$2::text,'active',true),$3,$3)`, tenant, group, before)
		data := inventory.Asset{Name: group, Active: true, Lifecycle: inventory.InUse, GroupID: group, NetworkDomain: "office", Criticality: "critical", Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{fmt.Sprintf("192.0.2.%d", i+1)}}}}
		if i == 1 {
			data.EDR = &inventory.EDRBinding{SensorID: "edr", RegistrationID: "reg_edr", ConnectorID: "plugin", DeviceID: "device", HostID: "host_b", ConfigSHA256: digest}
		}
		raw, _ := json.Marshal(data)
		exec(`INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,group_id,active,data,created_at,updated_at)
		 VALUES($1,'assets',$2,$2,1,$3,true,$4,$5,$5)`, tenant, "asset_"+group, group, raw, before)
		member, password := governanceMember(t, ctx, f.Owner, u, group+tenant)
		role, err := f.Runtime.SaveGovernanceRole(ctx, u, governance.RoleChange{ID: "role_" + group, Name: group, Enabled: true, AccessProfile: model.AccessProfile{Permissions: []string{model.ObserveAccess, model.ReportReadAccess}, AssetGroup: group}})
		require(t, err)
		require(t, f.Runtime.AssignGovernanceRole(ctx, u, governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: member.Revision}))
		readers = append(readers, authenticatedFaultHTTP(t, ctx, f.Runtime, api, member.Username, password))
	}
	exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,'mirror','镜像','reg_mirror',true)`, tenant)
	exec(`INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at)
	 VALUES($1,'mirror','eve','default','mirror','reg_mirror','office','镜像',$2,'active',1,100,8192,$3)`, tenant, u.ID, before)
	day := at.Format("2006-01-02")
	index := sharedEventIndex(t, "alerts", day)
	require(t, es.EnsurePolicy(ctx))
	require(t, es.EnsureIndex(ctx, index, day))
	var events []model.Alert
	for i := 1; i <= 2; i++ {
		when := at
		if i == 2 {
			when = at.Add(-2 * time.Minute)
		} // 触发告警在上期，独立端点影响发生在本期起点。
		d := model.Alert{TenantID: tenant, EventID: store.RandomID("evt_"), SensorID: "mirror", RegistrationID: "reg_mirror", SourceGenerationID: "generation", Timestamp: when, ObservedAt: when, ReceivedAt: when}
		d.Source.IP = fmt.Sprintf("192.0.2.%d", i)
		d.Destination.IP = "203.0.113.9"
		d.Event.Kind, d.Event.Dataset = "alert", "suricata.eve"
		d.Event.Original = fmt.Sprintf(`{"timestamp":%q,"event_type":"alert","src_ip":"192.0.2.%d","dest_ip":"203.0.113.9","alert":{"severity":1,"signature_id":123}}`, when.Format(time.RFC3339Nano), i)
		d.RawSHA256 = control.Digest([]byte(d.Event.Original))
		events = append(events, d)
	}
	edr := model.Alert{TenantID: tenant, SensorID: "edr", RegistrationID: "reg_edr", SourceGenerationID: "plugin", Timestamp: at, ObservedAt: at, ReceivedAt: at}
	edr.EventID = contract.DeviceAlertID(tenant, "reg_edr", "plugin", "device", "upstream_b")
	original, _ := json.Marshal(map[string]any{"@timestamp": at, "host": map[string]string{"id": "host_b"}, "event": map[string]any{"kind": "event", "outcome": "success", "category": []string{"process"}, "type": []string{"start"}}, "process": map[string]string{"entity_id": "proc_1", "executable": "example"}})
	payload, _ := json.Marshal(contract.DeviceAlertRecord{PluginID: "plugin", PluginName: "端点", DeviceID: "device", Alert: contract.DeviceAlert{ID: "upstream_b", Time: at, Severity: "critical", Name: "私有端点告警", HostID: "host_b", Raw: original}})
	edr.Event.Kind, edr.Event.Dataset, edr.Event.Original = "alert", "设备告警 · 端点", string(payload)
	edr.RawSHA256 = control.Digest(original)
	events = append(events, edr)
	for i, d := range events {
		events[i] = normalizedReportAlert(t, d)
	}
	for _, err := range es.Bulk(ctx, index, events) {
		require(t, err)
	}
	res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index))
	require(t, err)
	res.Body.Close()
	review := assessment.Record{EventID: events[1].EventID, SHA256: events[1].RawSHA256, Revision: 1, Basis: "human", Spec: assessment.Spec{Status: "closed", Verdict: "confirmed", Outcome: "success", Note: "已核对实际结果", Evidence: []string{edr.EventID}}}
	raw, _ := json.Marshal(review)
	exec(`INSERT INTO alert_assessment_changes(tenant_id,event_id,revision,created_by,idempotency_key_hash,input_hash,record,created_at,expires_at)
	 VALUES($1,$2,1,$3,'key','input',$4,$5,now()+interval '1 day')`, tenant, events[1].EventID, u.ID, raw, at.Add(time.Minute))
	// 独立告警应参与资产指标，即使尚未创建调查事件。
	impactQuery := analytics.ImpactQuery{CoverageQuery: analytics.CoverageQuery{Window: analytics.Window{Start: at, End: end}}}
	impact := func(c *liveHTTP, q analytics.ImpactQuery) analytics.ImpactPage {
		t.Helper()
		var p analytics.ImpactPage
		c.request("POST", "/overview/asset-impact", "", q, &p, 200)
		return p
	}
	imp := impact(full, impactQuery)
	checkGroupImpactAgainstSource(t, f, es, u, full, impactQuery.Window)
	if imp.Confirmed != 1 || imp.Pending != 1 || len(imp.Items) != 1 || imp.Items[0].ID != "asset_group_b" || imp.Items[0].Basis != "host" {
		t.Fatalf("独立告警或按资产去重不符 %+v", imp)
	}
	ag := impactQuery
	ag.Queue = "pending"
	groupA := impact(readers[0], ag)
	if groupA.Confirmed != 0 || groupA.Pending != 1 || len(groupA.Items) != 1 || groupA.Items[0].ID != "asset_group_a" {
		t.Fatal(groupA)
	}
	wire, _ := json.Marshal(groupA)
	if bytes.Contains(wire, []byte(edr.EventID)) || bytes.Contains(wire, []byte("asset_group_b")) {
		t.Fatal("泄露组外证据")
	}
	cross := ag
	cross.Snapshot = groupA.Snapshot
	readers[1].request("POST", "/overview/asset-impact", "", cross, nil, 409)
	early := impactQuery
	early.End = at.Add(time.Minute)
	if p := impact(full, early); p.Confirmed != 1 || p.Pending != 1 {
		t.Fatal("期末后的人工核实没有回到独立证据的发生时段", p)
	}
	late := impactQuery
	late.Start = at.Add(time.Nanosecond)
	if p := impact(full, late); p.Confirmed != 0 || p.Pending != 0 || p.WithoutEvidence != 2 {
		t.Fatal("已滑出窗口的告警仍在统计", p)
	}
	record := incident.Record{ID: "case_cross", Spec: incident.Spec{Title: "B组私有标题", Summary: "整案私有说明", Severity: "critical", Status: "open"}, CreatedAt: before, ExpiresAt: end.Add(24 * time.Hour)}
	write := func(revision int64, status string, when time.Time, docs []model.Alert) {
		t.Helper()
		record.Spec.Status = status
		record.Revision = revision
		record.RecordedAt = when
		record.Alerts = []incident.AlertEvidence{}
		for _, d := range docs {
			record.Alerts = append(record.Alerts, incident.AlertEvidence{AlertRef: incident.AlertRef{EventID: d.EventID, SHA256: d.RawSHA256}, SensorID: d.SensorID, ObservedAt: d.ObservedAt, EventTime: d.Timestamp})
		}
		raw, _ := json.Marshal(record)
		exec(`INSERT INTO incidents(tenant_id,id,revision,state,severity,record,created_at,expires_at) VALUES($1,$2,$3,$4,'critical',$5,$6,$7)
		  ON CONFLICT(tenant_id,id) DO UPDATE SET revision=excluded.revision,state=excluded.state,record=excluded.record`, tenant, record.ID, revision, status, raw, before, record.ExpiresAt)
		exec(`INSERT INTO incident_changes(tenant_id,incident_id,revision,created_by,operation,idempotency_key_hash,input_hash,record,created_at,expires_at)
		 VALUES($1,$2,$3,$4,'change',$5,'input',$6,$7,$8)`, tenant, record.ID, revision, u.ID, record.ID+fmt.Sprint(revision), raw, when, record.ExpiresAt)
	}
	write(1, "open", at.Add(time.Minute), events[:1])
	q := analytics.RiskQuery{CoverageQuery: analytics.CoverageQuery{Window: analytics.Window{Start: end.Add(-15 * time.Minute), End: end}}, Queue: "uncertain"}
	read := func(c *liveHTTP, q analytics.RiskQuery) analytics.RiskPage {
		t.Helper()
		var p analytics.RiskPage
		c.request("POST", "/overview/incident-risk", "", q, &p, 200)
		return p
	}
	a := read(readers[0], q)
	if a.Uncertain != 1 || len(a.Items) != 1 || a.Items[0].Revision != 0 || a.Items[0].Lower != 48 || a.Items[0].Upper != 83 {
		t.Fatalf("A 组分数不符 %+v", a)
	}
	write(2, "investigating", at.Add(2*time.Minute), events)
	a2 := read(readers[0], q)
	first, _ := json.Marshal(a)
	after, _ := json.Marshal(a2)
	if !bytes.Equal(first, after) || bytes.Contains(after, []byte(edr.EventID)) || bytes.Contains(after, []byte("私有")) {
		t.Fatal("组外变更改变可见回执", string(after))
	}
	q.Queue = "high"
	b := read(readers[1], q)
	adminView := read(full, q)
	if a.AlertProgress != nil || b.AlertProgress != nil || adminView.AlertProgress == nil {
		t.Fatal("组内风险统计继承了租户来源，或整租户缺少来源状态")
	}
	if b.High != 1 || len(b.Items) != 1 || b.Items[0].Lower != 80 || b.Items[0].Factors[4].Lower != 100 || b.Items[0].Revision != 0 || len(adminView.Items) != 1 || adminView.Items[0].Revision != 2 {
		t.Fatalf("B 组或整案评分不符 %+v %+v", b, adminView)
	}
	readers[0].request("GET", "/incidents/case_cross", "", nil, nil, 403)
	checkFrozenReport := verifyScopedRiskReport(t, f, api, u, full, readers, impactQuery.Window, a.Items[0].Receipt, b.Items[0].Receipt, edr.EventID)
	// 关闭和重开各自使用窗口末快照。旧窗口分页与详情不受后续状态影响。
	write(3, "closed", end.Add(100*time.Millisecond), events)
	q.Snapshot = adminView.Snapshot
	if p := read(full, q); p.High != 1 {
		t.Fatal(p)
	}
	q.Snapshot = ""
	q.End = end.Add(200 * time.Millisecond)
	if p := read(full, q); p.High != 0 || p.Uncertain != 0 {
		t.Fatal(p)
	}
	recovered := impactQuery
	recovered.End = q.End
	if p := impact(full, recovered); p.Confirmed != 1 || p.Items[0].ID != "asset_group_b" {
		t.Fatal("结案改变期内影响", p)
	}
	write(4, "open", end.Add(250*time.Millisecond), events)
	q.End = end.Add(300 * time.Millisecond)
	if p := read(full, q); p.High != 1 || p.Items[0].Revision != 4 {
		t.Fatal(p)
	}
	q.Snapshot = a.Snapshot
	full.request("POST", "/overview/incident-risk", "", q, nil, 409)
	// 相同上游对象从两个来源导入只算一次。另一个上游机构独立匹配同一端点后，才达到最高情报档。
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		body := strings.NewReader(`{"query":{"term":{"tenant_id":"` + tenant + `"}}}`)
		res, err := es.API.DeleteByQuery([]string{"sb-intelligence-evidence-v1"}, body, es.API.DeleteByQuery.WithContext(clean), es.API.DeleteByQuery.WithConflicts("proceed"))
		if err == nil {
			res.Body.Close()
		}
	})
	importFeed := func(name, uuid, org string, visibility ...string) intelligence.Source {
		sharing := "tenant"
		if len(visibility) > 0 {
			sharing = visibility[0]
		}
		t.Helper()
		src, err := f.Runtime.CreateIntelSource(ctx, u, "src_"+name, intelligence.NewSource{SourceSpec: intelligence.SourceSpec{Name: name, Owner: "情报组", License: "验收", Residency: "隔离环境", Sharing: sharing, Trust: "trusted", Format: intelligence.MISP}}, outbound.Policy{}, nil)
		require(t, err)
		raw := json.RawMessage(fmt.Sprintf(`{"Event":{"Orgc":{"uuid":%q},"Attribute":[{"uuid":%q,"timestamp":%d,"type":"ip-src","value":"192.0.2.2","to_ids":true}]}}`, org, uuid, at.Add(-time.Hour).Unix()))
		feed, err := intelligence.Parse(intelligence.MISP, raw)
		require(t, err)
		_, err = f.Runtime.ApplyIntelFeed(ctx, u, src.ID, "import_"+name, intelligence.Import{ExpectedRevision: src.Revision, Mode: "full", Document: raw}, feed, es)
		require(t, err)
		return src
	}
	one := "11111111-1111-4111-8111-111111111111"
	two := "22222222-2222-4222-8222-222222222222"
	importFeed("original", one, one)
	importFeed("relay", one, one)
	q.Snapshot = ""
	q.End = time.Now().UTC().Truncate(time.Microsecond).Add(-time.Nanosecond)
	if p := read(readers[1], q); p.High != 1 || p.Items[0].Factors[3].Lower != 50 {
		t.Fatal("转发被当作独立来源", p)
	}
	independent := importFeed("independent", two, two)
	q.End = time.Now().UTC().Truncate(time.Microsecond).Add(-time.Nanosecond)
	verified := read(readers[1], q)
	if verified.High != 1 || verified.Items[0].Factors[3].Lower != 100 {
		t.Fatal("双来源未确认", verified)
	}
	_, err = f.Runtime.ChangeIntelSource(ctx, u, independent.ID, intelligence.StateChange{ExpectedRevision: independent.Revision + 1, State: "withdrawn"})
	require(t, err)
	q.Snapshot = verified.Snapshot
	_ = read(readers[1], q)
	q.Snapshot = ""
	q.End = time.Now().UTC().Truncate(time.Microsecond).Add(-time.Nanosecond)
	if p := read(readers[1], q); p.Items[0].Factors[3].Lower != 50 {
		t.Fatal("撤回后的修订仍参与评分", p)
	}

	// 缺失中间修订时，仅有历史可见告警的一组会获知历史不完整。
	record.ID = "case_gap_b"
	write(1, "open", at.Add(time.Minute), events[1:2])
	write(3, "closed", end.Add(500*time.Millisecond), events[1:2])
	q.End = end
	q.Queue = "uncertain"
	if p := read(readers[0], q); p.HistoryIncomplete || p.Uncertain != 1 {
		t.Fatal("其他组的历史缺口被泄露", p)
	}
	if p := read(readers[1], q); !p.HistoryIncomplete {
		t.Fatal("已核实关联的历史缺口被遗漏", p)
	}
	exec(`UPDATE inventory_objects SET group_id='group_b',data=jsonb_set(data,'{group_id}','"group_b"'),revision=2,updated_at=now()
	  WHERE tenant_id=$1 AND kind='assets' AND id='asset_group_a'`, tenant)
	q.Snapshot = a.Snapshot
	readers[0].request("POST", "/overview/incident-risk", "", q, nil, 409)
	q.Snapshot = ""
	if p := read(readers[0], q); p.High != 0 || p.Uncertain != 0 || p.HistoryIncomplete {
		t.Fatal("撤权后仍有历史明细", p)
	}
	readers[0].request("POST", "/overview/asset-impact", "", cross, nil, 409)
	if p := impact(readers[0], ag); p.Pending != 0 || p.Confirmed != 0 || p.WithoutEvidence != 0 {
		t.Fatal("撤权后仍计入资产", p)
	}
	checkFrozenReport()

	// 在同一组可核实事实中，资产重要性与受限来源使管理员和普通观测者落入不同队列。
	importFeed("group_private", two, two, "restricted")
	exec(`UPDATE inventory_objects SET data=jsonb_set(data,'{criticality}','"high"') WHERE tenant_id=$1 AND kind='assets'`, tenant)
	verifyGroupRiskObserverCounts(t, f, es, u, full)

}
