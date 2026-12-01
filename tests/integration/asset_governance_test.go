//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestAssetGovernanceVersionsGroupsAndPreservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant, other := store.RandomID("asset_scope_"), store.RandomID("asset_scope_")
	password := store.Token()
	for _, id := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "资产治理夹具", id, password, "admin"))
	}
	a := authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime}, tenant, password)
	b := authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime}, other, password)
	save := func(kind, id string, expected int64, data any) (row inventory.Record) {
		t.Helper()
		a.request("POST", "/inventory/"+kind, "", map[string]any{"id": id, "expected_revision": expected, "data": data}, &row, 201)
		return row
	}
	for _, org := range []string{"organization_a", "organization_b"} {
		save("organizations", org, 0, inventory.Entity{Name: org, Active: true})
	}
	save("businesses", "business_a", 0, inventory.Entity{Name: "应用业务", Active: true, OrganizationID: "organization_a", Criticality: "high"})
	asset := inventory.Asset{Name: "治理资产", Active: true, Criticality: "high", NetworkDomain: "生产一区", OrganizationID: "organization_a", BusinessID: "business_a", Tags: []string{"应用"},
		Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{"192.0.2.11"}}}}
	first := save("assets", "asset_a", 0, asset)
	peer := inventory.Asset{Name: "同观测域", Active: true, Criticality: "normal", NetworkDomain: asset.NetworkDomain, Interfaces: asset.Interfaces}
	save("assets", "asset_peer", 0, peer)
	peer.NetworkDomain = "生产二区"
	save("assets", "asset_far", 0, peer)
	rule := &inventory.GroupRule{Tags: []string{"应用"}, NetworkDomain: asset.NetworkDomain, Prefix: "192.0.2.11/24", BusinessID: "business_a"}
	var preview struct{ Count int }
	a.request("POST", "/inventory/groups/preview", "", rule, &preview, 200)
	if preview.Count != 1 {
		t.Fatal("动态预览应按标签、域、网段和业务匹配", preview)
	}
	save("groups", "asset_dynamic", 0, inventory.Group{Name: "应用动态组", Active: true, Rule: rule})
	before := time.Now().UTC()
	var members inventory.Page
	a.request("GET", "/inventory/membership?group_id=asset_dynamic", "", nil, &members, 200)
	if len(members.Items) != 1 || members.Items[0].ID != first.ID {
		t.Fatal("动态组当前归属不符", members)
	}
	asset.OrganizationID, asset.BusinessID = "organization_b", ""
	save("assets", "asset_a", 1, asset)
	a.request("GET", "/inventory/membership?group_id=asset_dynamic", "", nil, &members, 200)
	if len(members.Items) != 0 {
		t.Fatal("移交业务后动态成员未刷新", members)
	}
	path := "/inventory/membership?group_id=asset_dynamic&at=" + url.QueryEscape(before.Format(time.RFC3339Nano))
	a.request("GET", path, "", nil, &members, 200)
	if len(members.Items) != 1 || members.Items[0].Revision != 1 || members.Items[0].ValidUntil == nil {
		t.Fatal("按指定时刻查询应保留原归属与有效窗", members)
	}
	b.request("GET", path, "", nil, nil, 404)
	var line store.AssetConflictPage
	a.request("GET", "/inventory/assets/asset_a/conflicts", "", nil, &line, 200)
	if len(line.Items) != 2 || line.Items[0].PeerID != "asset_peer" || line.Items[1].PeerID != "asset_peer" ||
		!line.Items[0].Since.Equal(line.Items[1].Until) {
		t.Fatal("地址冲突应沿同域有效窗分修订展示", line)
	}
	lifecycle := "/inventory/assets/asset_a/lifecycle"
	change := func(action string, revision int64, status int) {
		t.Helper()
		a.request("POST", lifecycle, "", map[string]any{"action": action, "expected_revision": revision}, nil, status)
	}
	change("maintain", 2, 200)
	change("retire", 2, 409)
	var record incident.Record
	a.request("POST", "/incidents", "asset_open_case", incident.Create{Spec: incident.Spec{Title: "保全依赖", Category: "other", Severity: "low",
		Status: "open", Summary: "对应资产仍参与调查", AssetIDs: []string{first.ID}}, Alerts: []incident.AlertRef{}}, &record, 200)
	change("retire", 3, 409)
	var user struct{ ID string }
	a.request("GET", "/auth/me", "", nil, &user, 200)
	closed := record.Spec
	closed.Status, closed.OwnerID = "closed", user.ID
	closed.Closure = &incident.Closure{Reason: "resolved", RootCause: "测试资产退役", Impact: "测试夹具", Remediation: "完成核对",
		Verification: "实际记录已核对", Evidence: []string{"夹具复核"}}
	a.request("POST", "/incidents/"+record.ID, "asset_close_case", incident.Change{ExpectedRevision: record.Revision, Spec: closed,
		Note: "解除活动调查依赖", AddAlerts: []incident.AlertRef{}}, nil, 200)
	change("retire", 3, 200)
	change("restore", 4, 200)
	var state inventory.Record
	a.request("GET", "/inventory/assets/asset_a", "", nil, &state, 200)
	var payload inventory.Asset
	require(t, json.Unmarshal(state.Data, &payload))
	if state.Revision != 5 || payload.Phase() != inventory.InUse || !payload.Active {
		t.Fatal("事务回滚、退役或恢复状态不一致", state)
	}
}
