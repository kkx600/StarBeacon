//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestMonitoringCoverageTwoSourcesHistoryAndAuthorization(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, foreign, password := store.RandomID("coverage_"), store.RandomID("coverage_"), store.Token()
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, f.Owner, id, "覆盖验收", id, password, "admin"))
	}
	u, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant); deleteTenantEvents(t, es, foreign) })
	start := time.Now().UTC().Truncate(flowmeter.Interval).Add(-time.Hour)
	end := start.Add(10 * time.Second)
	before := start.Add(-time.Hour)
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, sql, args...)
		require(t, err)
	}
	for _, group := range []string{"visible", "hidden"} {
		exec(`INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data,created_at,updated_at)
	 VALUES($1,'groups',$2,$2,1,true,jsonb_build_object('name',$2::text,'active',true),$3,$3)`, tenant, group, before)
	}
	asset := func(id, domain, ip, group string, phase inventory.Lifecycle) {
		t.Helper()
		data, err := json.Marshal(inventory.Asset{Name: id, Active: phase != inventory.Retired, Lifecycle: phase, GroupID: group, NetworkDomain: domain, Criticality: "normal", Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{ip}}}})
		require(t, err)
		exec(`INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,group_id,active,data,created_at,updated_at)
		 VALUES($1,'assets',$2,$2,1,$3,$4,$5,$6,$6)`, tenant, id, group, phase != inventory.Retired, data, before)
	}
	asset("asset_left", "mirror", "192.0.2.10", "visible", inventory.InUse)
	asset("asset_right", "mirror", "192.0.2.11", "visible", "")
	asset("asset_ambiguous", "mirror", "192.0.2.15", "visible", inventory.InUse)
	asset("asset_conflict", "mirror", "192.0.2.15", "hidden", inventory.InUse)
	asset("asset_moved", "mirror", "192.0.2.12", "hidden", inventory.InUse)
	asset("asset_reused", "mirror", "192.0.2.13", "visible", inventory.InUse)
	exec(`INSERT INTO inventory_history(tenant_id,kind,id,revision,name,active,data,valid_from) SELECT tenant_id,kind,id,revision,name,active,data,updated_at FROM inventory_objects WHERE tenant_id=$1 AND kind='assets' AND id='asset_reused'`, tenant)
	exec(`UPDATE inventory_objects SET revision=2,data=jsonb_set(data,'{interfaces,0,ips}','["192.0.2.14"]'),updated_at=$2 WHERE tenant_id=$1 AND kind='assets' AND id='asset_reused'`, tenant, start.Add(5*time.Second))
	asset("asset_a", "meter", "198.51.100.10", "visible", inventory.InUse)
	asset("asset_b", "meter", "198.51.100.11", "hidden", inventory.InUse)
	asset("asset_quiet", "meter", "198.51.100.12", "visible", inventory.InUse)
	asset("asset_other", "unknown", "192.0.2.10", "visible", inventory.InUse)
	asset("asset_legacy_a", "legacy", "192.0.2.31", "hidden", inventory.InUse)
	asset("asset_legacy_b", "legacy", "192.0.2.32", "hidden", inventory.InUse)
	asset("asset_maintenance", "meter", "198.51.100.13", "visible", inventory.Maintenance)
	asset("asset_retired", "meter", "198.51.100.14", "visible", inventory.Retired)
	for _, domain := range []string{"mirror", "meter"} {
		exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,$2,$2,$3,true)`, tenant, "probe_"+domain, "reg_"+domain)
		exec(`INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at)
		 VALUES($1,$2,'eve','default',$3,$4,$5,$2,$6,'active',1,100,8192,$7)`, tenant, "src_"+domain, "probe_"+domain, "reg_"+domain, domain, u.ID, before)
	}
	day := start.Format("2006-01-02")
	index := sharedEventIndex(t, "context", day)
	require(t, es.EnsurePolicy(ctx))
	require(t, es.EnsureIndex(ctx, index, day))
	var events []model.Alert
	flow := func(owner, domain, reg, src, dst string, at time.Time) {
		id := store.RandomID("flow_")
		doc := model.Alert{TenantID: owner, SchemaVersion: "1.0", EventID: id, SensorID: "probe_" + domain, RegistrationID: reg, SourceGenerationID: "generation", Sequence: "1", RawSHA256: control.Digest([]byte(id)), Timestamp: at, ObservedAt: at, ReceivedAt: at, Source: model.Endpoint{IP: src}, Destination: model.Endpoint{IP: dst}}
		doc.Event.Kind, doc.Event.Dataset = "flow", "suricata.eve"
		events = append(events, doc)
	}
	flow(tenant, "mirror", "reg_mirror", "192.0.2.15", "203.0.113.1", start)
	flow(tenant, "mirror", "reg_mirror", "192.0.2.10", "192.0.2.11", start)
	flow(tenant, "mirror", "reg_mirror", "192.0.2.10", "192.0.2.11", start.Add(time.Second))
	flow(tenant, "mirror", "reg_mirror", "192.0.2.14", "203.0.113.1", start.Add(5*time.Second-time.Microsecond))
	// 新地址在登记生效前、旧地址在交回后都不能证明新任持有人。
	flow(tenant, "mirror", "reg_mirror", "192.0.2.13", "203.0.113.1", start.Add(6*time.Second))
	flow(tenant, "mirror", "reg_mirror", "192.0.2.12", "203.0.113.1", end)
	flow(foreign, "mirror", "reg_mirror", "192.0.2.12", "203.0.113.1", start)
	flow(tenant, "mirror", "old_reg", "192.0.2.12", "203.0.113.1", start)
	flow(tenant, "meter", "reg_meter", "198.51.100.10", "203.0.113.1", start.Add(time.Second))
	for _, err := range es.Bulk(ctx, index, events) {
		require(t, err)
	}
	zero := uint64(0)
	writeMeter := func(at time.Time, epoch string, rows []flowmeter.Bucket) {
		t.Helper()
		window := flowmeter.Window{Interface: "eth0", Epoch: epoch, Start: at, Sequence: at.Unix() / 5, Revision: 1, Drops: &zero, Rows: rows}
		require(t, es.UpsertFlowMetrics(ctx, f.Runtime, flowmeter.Envelope{Tenant: tenant, Sensor: "probe_meter", Registration: "reg_meter", Domain: "meter", Assignment: 1, Retention: 180, Window: window}))
	}
	rows := []flowmeter.Bucket{{A: netip.MustParseAddr("198.51.100.10"), B: netip.MustParseAddr("198.51.100.11"), Label: flowmeter.Label{Status: "unknown"}, AToB: 180, Packets: 2, Active: 1, New: 1}}
	writeMeter(start, "first", rows)
	writeMeter(start, "restart", rows)
	refresh := func() {
		t.Helper()
		res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index, contract.SharedIndexPrefix+"app-metrics-5s-*"))
		require(t, err)
		res.Body.Close()
	}
	refresh()
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, tenant, password)
	q := analytics.CoverageQuery{Window: analytics.Window{Start: start, End: end}, NetworkDomain: "meter"}
	read := func(client *liveHTTP, q analytics.CoverageQuery) analytics.CoveragePage {
		t.Helper()
		var page analytics.CoveragePage
		client.request("POST", "/overview/coverage", "", q, &page, 200)
		return page
	}
	partial := read(client, q)
	if partial.Total != 3 || partial.Observed != 2 || partial.Unknown != 1 || partial.Unseen != 0 || partial.Watermark == nil || !partial.Watermark.Equal(start.Add(5*time.Second)) {
		t.Fatalf("重复窗口填补了缺口或丢失一端：%+v", partial)
	}
	writeMeter(start.Add(5*time.Second), "first", []flowmeter.Bucket{})
	refresh()
	q.Snapshot = partial.Snapshot
	client.request("POST", "/overview/coverage", "", q, nil, 409)
	q.Snapshot = ""
	full := read(client, q)
	if full.Observed != 2 || full.Unseen != 1 || full.Unknown != 0 || full.Items[0].MeterAt == nil || full.Items[0].MirrorAt == nil || full.Items[1].MeterAt == nil || full.Items[1].MirrorAt != nil || full.Watermark == nil || !full.Watermark.Equal(end) {
		t.Fatalf("计量、双来源去重或真实水位错误：%+v", full)
	}
	legacyDoc, err := json.Marshal(map[string]any{"tenant_id": tenant, "network_domain": "legacy", "start": start, "rows": []map[string]any{{"asset_id": "asset_legacy_a", "packets": 1}}})
	require(t, err)
	legacyRes, err := es.API.Index(contract.SharedIndexPrefix+"app-metrics-5s-r180-d"+start.Format("2006.01.02"), bytes.NewReader(legacyDoc), es.API.Index.WithDocumentID(store.RandomID("legacy_")), es.API.Index.WithRefresh("true"), es.API.Index.WithContext(ctx))
	require(t, err)
	legacyRes.Body.Close()
	if legacyRes.IsError() {
		t.Fatal("旧计量夹具未入库", legacyRes.StatusCode)
	}
	q.NetworkDomain = "legacy"
	legacy := read(client, q)
	if legacy.Observed != 1 || legacy.Unknown != 1 || legacy.Unseen != 0 || legacy.Items[0].MeterAt == nil {
		t.Fatalf("旧计量只可确认已记录的一端：%+v", legacy)
	}
	q.NetworkDomain = "mirror"
	mirror := read(client, q)
	if mirror.Total != 6 || mirror.Observed != 2 || mirror.Unknown != 4 || mirror.Unseen != 0 {
		t.Fatalf("镜像双端、时间边界、历史地址或注册代次错误：%+v", mirror)
	}
	// 暂停来源后仍能核对暂停前的镜像记录，暂停之后的新记录不能补入该窗口。
	exec(`UPDATE ingest_sources SET state='paused' WHERE tenant_id=$1 AND id='src_mirror'`, tenant)
	exec(`INSERT INTO operation_audits(tenant_id,user_id,action,object_id,request_id,created_at) VALUES($1,$2,'data_source.pause','src_mirror','coverage_pause',$3)`, tenant, u.ID, start.Add(2*time.Second))
	flow(tenant, "mirror", "reg_mirror", "192.0.2.12", "203.0.113.1", start.Add(3*time.Second))
	for _, err := range es.Bulk(ctx, index, events[len(events)-1:]) {
		require(t, err)
	}
	refresh()
	paused := read(client, q)
	if paused.Observed != 2 || paused.Unknown != 4 {
		t.Fatalf("来源暂停改变了历史观测或接纳了暂停后的观测：%+v", paused)
	}
	q.NetworkDomain = ""
	q.Limit = 10
	firstPage := read(client, q)
	q.Page, q.Snapshot = 2, firstPage.Snapshot
	secondPage := read(client, q)
	if len(firstPage.Items) != 10 || len(secondPage.Items) != firstPage.Total-10 || secondPage.Snapshot != firstPage.Snapshot || secondPage.Items[0].ID <= firstPage.Items[9].ID {
		t.Fatal("覆盖率明细分页偏离了汇总快照")
	}
	q.Page, q.Limit, q.Snapshot = 1, 20, ""
	member, pw := governanceMember(t, ctx, f.Owner, u, "scope_"+tenant)
	role, err := f.Runtime.SaveGovernanceRole(ctx, u, governance.RoleChange{ID: "role_visible", Name: "覆盖授权", Enabled: true, AccessProfile: model.AccessProfile{Permissions: []string{model.ObserveAccess}, AssetGroup: "visible"}})
	require(t, err)
	require(t, f.Runtime.AssignGovernanceRole(ctx, u, governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: member.Revision}))
	limited := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, member.Username, pw)
	scoped := read(limited, q)
	if scoped.Total != 7 || scoped.Observed != 3 || scoped.Scope.Group != "visible" || scoped.Unknown != 3 || scoped.Watermark != nil {
		t.Fatalf("授权分母或未配置域有误：%+v", scoped)
	}
	for _, item := range scoped.Items {
		if item.ID == "asset_b" || item.ID == "asset_moved" {
			t.Fatal("返回了组外资产", item)
		}
	}
	limited.request("POST", "/overview", "", q.Window, nil, 403)
	other := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, foreign, password)
	empty := read(other, q)
	if empty.Total != 0 || len(empty.Items) != 0 || empty.Watermark != nil || empty.Scope.Tenant != foreign {
		t.Fatalf("跨租户或空分母异常：%+v", empty)
	}
	// 缺失组外资产的登记历史不影响受限用户。对可见范围的分母不能推成零。
	exec(`UPDATE inventory_objects SET revision=2,updated_at=$2 WHERE tenant_id=$1 AND kind='assets' AND id='asset_b'`, tenant, end.Add(time.Second))
	client.request("POST", "/overview/coverage", "", q, nil, 422)
	if read(limited, q).Total != scoped.Total {
		t.Fatal("组外历史影响了当前资产组")
	}
}
