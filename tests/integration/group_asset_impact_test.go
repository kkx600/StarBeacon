//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

const impactGrantsPath = "/governance/group-asset-impact-grants"
const groupImpactPath = "/overview/group-asset-impact"

func TestGroupAssetImpactPeriodsAndPermissions(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	// 模拟先迁移后创建角色。仅撤掉独立测试库中既有角色在本表上的授权。
	_, err := f.Owner.Pool.Exec(ctx, `REVOKE ALL ON group_asset_impact_grants FROM starbeacon_app`)
	require(t, err)
	runtime, err := pgx.ParseConfig(f.RuntimeDSN)
	require(t, err)
	require(t, admin.CreateRuntimeRole(ctx, f.Owner, runtime.Password))
	var destructive bool
	require(t, f.Runtime.Pool.QueryRow(ctx, `SELECT has_table_privilege(current_user,'group_asset_impact_grants','DELETE,TRUNCATE')`).Scan(&destructive))
	if destructive {
		t.Fatal("运行角色不应能物理删除或清空授权记录")
	}
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	parent, group := groupRiskCompany(t, f, es, "集团")
	source, issuer := groupRiskCompany(t, f, es, "首家子公司")
	_, other := groupRiskCompany(t, f, es, "无委托集团")
	path := groupImpactPath + "/" + source.TenantID
	until := time.Now().UTC().Add(time.Hour)
	start := until.Add(-25 * time.Hour)
	change := func(route, action string, rev int64, expiry *time.Time) store.GroupGrant {
		t.Helper()
		var row store.GroupGrant
		issuer.request("POST", route, "", store.GroupGrantChange{RecipientID: parent.TenantID, Action: action, ExpectedRevision: rev, ExpiresAt: expiry}, &row, 200)
		return row
	}
	width := func(end time.Time) analytics.Window { return analytics.Window{Start: start, End: end} }
	list := func(w analytics.Window, expect *time.Time) {
		t.Helper()
		var envelope struct {
			Window analytics.Window             `json:"window"`
			Items  []map[string]json.RawMessage `json:"items"`
		}
		group.request("POST", groupImpactPath, "", w, &envelope, 200)
		if !envelope.Window.Start.Equal(w.Start) || !envelope.Window.End.Equal(w.End) || envelope.Items == nil {
			t.Fatal("清单和查询期间不符", envelope)
		}
		if expect == nil {
			if len(envelope.Items) != 0 {
				t.Fatal("未授权的公司仍在清单", envelope)
			}
			group.request("POST", path, "", w, nil, 404)
			return
		}
		if len(envelope.Items) != 1 || len(envelope.Items[0]) != 3 {
			t.Fatal("只允许共享公司身份和实际统计期间", envelope)
		}
		row := envelope.Items[0]
		var actual analytics.Window
		require(t, json.Unmarshal(row["window"], &actual))
		if string(row["tenant_id"]) != `"`+source.TenantID+`"` || string(row["name"]) != `"首家子公司"` || !actual.Start.Equal(*expect) || !actual.End.Equal(w.End) {
			t.Fatal("内容或共享期间错误", row)
		}
		var wire map[string]json.RawMessage
		group.request("POST", path, "", w, &wire, 200)
		var counted analytics.Window
		require(t, json.Unmarshal(wire["window"], &counted))
		if len(wire) != 4 || !counted.Start.Equal(*expect) || !counted.End.Equal(w.End) || string(wire["confirmed"]) != `"0"` || string(wire["pending"]) != `"0"` || string(wire["without_evidence"]) != `"0"` {
			t.Fatal("空租户的已核实零值或对外字段错误", wire)
		}
	}
	change("/governance/group-asset-grants", "grant", 0, &until)
	change("/governance/group-risk-grants", "grant", 0, &until)
	list(width(time.Now()), nil)
	first := change(impactGrantsPath, "grant", 0, &until)
	if first.EffectiveFrom == nil {
		t.Fatal("缺少共享起点")
	}
	var grants struct {
		Items []store.GroupGrant `json:"items"`
	}
	issuer.request("GET", impactGrantsPath, "", nil, &grants, 200)
	if len(grants.Items) != 1 || grants.Items[0].RecipientID != parent.TenantID || grants.Items[0].State != "active" || grants.Items[0].Revision != first.Revision {
		t.Fatal("新安装后签发方未读到当前关键资产影响授权", grants.Items)
	}
	list(width(*first.EffectiveFrom), nil)
	list(width(first.EffectiveFrom.Add(time.Nanosecond)), first.EffectiveFrom)
	w := width(time.Now().UTC())
	list(w, first.EffectiveFrom)
	next := until.Add(time.Hour)
	renewed := change(impactGrantsPath, "grant", 1, &next)
	if renewed.EffectiveFrom == nil || !renewed.EffectiveFrom.Equal(*first.EffectiveFrom) {
		t.Fatal("续期改变起点", renewed)
	}
	list(w, first.EffectiveFrom)
	other.request("POST", path, "", w, nil, 404)
	group.request("POST", path, "", width(until), nil, 400)
	member, password := governanceMember(t, ctx, f.Owner, parent, "impact_read_"+parent.TenantID)
	observer := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, member.Username, password)
	observer.request("POST", path, "", w, nil, 200)
	observer.request("GET", impactGrantsPath, "", nil, nil, 403)
	_, err = f.Runtime.SaveInventory(ctx, parent, "groups", "limited", 0, json.RawMessage(`{"name":"受限资产组","active":true}`), "limited")
	require(t, err)
	role, err := f.Runtime.SaveGovernanceRole(ctx, parent, governance.RoleChange{ID: "role_group_limited", Name: "组内观测", Enabled: true, AccessProfile: model.AccessProfile{AssetGroup: "limited", Permissions: []string{model.ObserveAccess}}})
	require(t, err)
	require(t, f.Runtime.AssignGovernanceRole(ctx, parent, governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: member.Revision}))
	limited := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, member.Username, password)
	limited.request("POST", path, "", w, nil, 403)
	limited.request("POST", groupImpactPath, "", w, nil, 403)
	require(t, f.Runtime.TenantTx(ctx, parent.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE group_asset_impact_grants SET revoked_at=now() WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID)
		if err == nil && tag.RowsAffected() != 0 {
			t.Fatal("接收方改写了签发方的授权")
		}
		return err
	}))

	// 阻塞资产历史读取，使撤销确实发生在子公司计算过程中。
	lock, err := f.Owner.Pool.Begin(ctx)
	require(t, err)
	defer lock.Rollback(ctx)
	_, err = lock.Exec(ctx, `LOCK TABLE inventory_history IN ACCESS EXCLUSIVE MODE`)
	require(t, err)
	readCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := f.Runtime.GroupAssetImpact(readCtx, es, parent, source.TenantID, w); done <- e }()
	eventually(t, readCtx, "资产统计正在等待子公司的历史", func() bool {
		var waiting bool
		e := f.Owner.Pool.QueryRow(readCtx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT EXISTS(SELECT 1 FROM inventory_objects o%')`).Scan(&waiting)
		return e == nil && waiting
	})
	change(impactGrantsPath, "revoke", 2, nil)
	require(t, lock.Commit(ctx))
	if e := <-done; !errors.Is(e, governance.ErrMissing) {
		t.Fatal("撤销时仍可读出统计", e)
	}
	list(w, nil)
	fresh := change(impactGrantsPath, "grant", 3, &until)
	if fresh.EffectiveFrom == nil || !fresh.EffectiveFrom.After(w.End) {
		t.Fatal("重签未重设起点", fresh)
	}
	list(w, nil)
	list(width(time.Now()), fresh.EffectiveFrom)
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE group_asset_impact_grants SET expires_at=clock_timestamp()-interval '1 microsecond' WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID)
	require(t, err)
	list(width(time.Now()), nil)
	var audits int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND object_id=$2 AND action LIKE 'governance.group_asset_impact.%'`, source.TenantID, parent.TenantID).Scan(&audits))
	if audits != 4 {
		t.Fatal("签发、续期、撤销、重签的审计数不符", audits)
	}
}

// 使用同一批经过端点核实和仅有关联告警的资产，对账两个不同授权起点的集团。
func checkGroupImpactAgainstSource(t *testing.T, f *isolatedDatabase, es *store.Elasticsearch, source model.Principal, client *liveHTTP, w analytics.Window) {
	t.Helper()
	ctx := t.Context()
	for _, start := range []time.Time{w.Start, w.Start.Add(time.Microsecond)} {
		parent, group := groupRiskCompany(t, f, es, "集团对账")
		until := time.Now().Add(time.Hour)
		client.request("POST", impactGrantsPath, "", store.GroupGrantChange{RecipientID: parent.TenantID, Action: "grant", ExpiresAt: &until}, nil, 200)
		// 两份已签发委托按夹具时间轴落在告警发生时和后一微秒。
		_, err := f.Owner.Pool.Exec(ctx, `UPDATE group_asset_impact_grants SET effective_from=$3 WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID, start)
		require(t, err)
		query := analytics.Window{Start: w.Start.Add(-time.Hour), End: w.End}
		var received store.GroupImpactCounts
		group.request("POST", groupImpactPath+"/"+source.TenantID, "", query, &received, 200)
		var local analytics.ImpactPage
		client.request("POST", "/overview/asset-impact", "", analytics.Window{Start: start, End: w.End}, &local, 200)
		if !received.Window.Start.Equal(start) || !received.Window.End.Equal(w.End) || received.Confirmed != local.Confirmed || received.Pending != local.Pending || received.WithoutEvidence != local.WithoutEvidence {
			t.Fatal("集团与实际授权期间的本公司台账不符", received, local)
		}
		if start.Equal(w.Start) && (received.Confirmed != 1 || received.Pending != 1 || received.WithoutEvidence != 0) || start.After(w.Start) && (received.Confirmed != 0 || received.Pending != 0 || received.WithoutEvidence != 2) {
			t.Fatal("授权前事实改变了共享期间的计数", received)
		}
	}
}
