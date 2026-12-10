//go:build integration

package integration

import (
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/migrations"
	"github.com/pressly/goose/v3"
	"github.com/redis/go-redis/v9"
)

func TestGroupAssetGrantsDashboardAndPublishedReport(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	options, err := redis.ParseURL(os.Getenv("SB_REDIS_URL"))
	require(t, err)
	options.DB = 14
	cache := redis.NewClient(options)
	t.Cleanup(func() { require(t, cache.Close()) })
	password := store.Token()
	company := func(name string) (model.Principal, *liveHTTP) {
		t.Helper()
		id := store.RandomID("it_group_")
		require(t, admin.Bootstrap(ctx, f.Owner, id, name, id, password, "admin"))
		u, _, err := f.Runtime.Password(ctx, id)
		require(t, err)
		return u, authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es, Redis: cache}, id, password)
	}
	parent, group := company("集团总部")
	east, eastAdmin := company("东区子公司")
	west, westAdmin := company("西区子公司")
	empty, emptyAdmin := company("无资产子公司")
	asset := func(u model.Principal, id, ip string, revision int64) {
		t.Helper()
		raw := json.RawMessage(`{"name":"共享设备","network_domain":"office","active":true,"criticality":"normal","interfaces":[{"name":"eth0","ips":["` + ip + `"]}]}`)
		_, err := f.Runtime.SaveInventory(ctx, u, "assets", id, revision, raw, id)
		require(t, err)
	}
	asset(east, "shared", "192.0.2.17", 0)
	asset(west, "shared", "192.0.2.17", 0)
	asset(east, "shared", "192.0.2.17", 1)
	window := analytics.Window{Start: time.Now().UTC().Truncate(time.Hour).Add(-time.Hour), End: time.Now().UTC().Truncate(time.Hour)}
	overview := func(want map[string]int64) {
		t.Helper()
		var value struct {
			Inventory analytics.Inventory    `json:"inventory"`
			Group     *analytics.GroupAssets `json:"group_assets"`
		}
		group.request("POST", "/overview", "", window, &value, 200)
		if value.Inventory.Assets != "0" || value.Group == nil || value.Group.Definition != analytics.GroupAssetDefinition || value.Group.ObservedAt.IsZero() {
			t.Fatal("集团本租户资产数与授权汇总的口径错误", value)
		}
		checkGroupAssetCounts(t, value.Group, want)
	}
	overview(nil)
	until := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	path := "/governance/group-asset-grants"
	change := func(client *liveHTTP, action string, prior int64, end *time.Time, status int) store.GroupAssetGrant {
		t.Helper()
		var out store.GroupAssetGrant
		client.request("POST", path, "", store.GroupAssetGrantChange{RecipientID: parent.TenantID, Action: action, ExpectedRevision: prior, ExpiresAt: end}, &out, status)
		return out
	}
	change(group, "grant", 0, &until, 400)
	change(eastAdmin, "grant", 0, &until, 200)
	change(eastAdmin, "grant", 0, &until, 200)
	change(westAdmin, "grant", 0, &until, 200)
	change(emptyAdmin, "grant", 0, &until, 200)
	all := map[string]int64{east.TenantID: 1, west.TenantID: 1, empty.TenantID: 0}
	overview(all)
	group.request("GET", "/inventory/assets/shared", "", nil, nil, 404)
	// 运行角色也不能直接从集团的事务看子公司原资产，更不能改动它的授权。
	require(t, f.Runtime.TenantTx(ctx, parent.TenantID, func(tx pgx.Tx) error {
		var assets int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM inventory_objects WHERE tenant_id=$1 AND kind='assets'`, east.TenantID).Scan(&assets); err != nil {
			return err
		}
		if assets != 0 {
			t.Fatal("集团可读取子公司的原始资产")
		}
		updated, err := tx.Exec(ctx, `UPDATE group_asset_grants SET revoked_at=now() WHERE tenant_id=$1 AND recipient_id=$2`, east.TenantID, parent.TenantID)
		if err == nil && updated.RowsAffected() != 0 {
			t.Fatal("集团改写了子公司授出的授权")
		}
		return err
	}))
	var job assistant.Job
	group.request("POST", "/analysis/jobs", "frozen_contributions", assistant.Request{Kind: "topic", Title: "集团资产核对", Timezone: "UTC", Window: window}, &job, 202)
	for i, action := range []string{"submit", "approve", "publish"} {
		group.request("POST", "/analysis/jobs/"+job.ID+"/publication", "", store.ReportPublicationChange{Action: action, ExpectedRevision: int64(i)}, nil, 200)
	}
	readReport := func(u model.Principal, want map[string]int64, hidden ...string) {
		t.Helper()
		got, err := f.Runtime.ReportForDownload(ctx, u, job.ID)
		require(t, err)
		checkGroupAssetCounts(t, got.ReportGroupAssets, want)
		html, err := assistant.ReportHTML(got)
		require(t, err)
		for key := range want {
			if !strings.Contains(string(html), key) {
				t.Fatal("下载正文缺少获授权子公司的贡献", key)
			}
		}
		for _, key := range hidden {
			if strings.Contains(string(html), key) {
				t.Fatal("下载正文泄露已撤销或受限的贡献", key)
			}
		}
	}
	readReport(parent, all)
	renewal := until.Add(time.Hour)
	if renewed := change(westAdmin, "grant", 1, &renewal, 200); renewed.Revision != 2 || !renewed.ExpiresAt.Equal(renewal) {
		t.Fatal("连续续期应保留授权并返回新的修订和期限", renewed)
	}
	readReport(parent, all)
	asset(east, "second", "192.0.2.18", 0)
	overview(map[string]int64{east.TenantID: 2, west.TenantID: 1, empty.TenantID: 0})
	readReport(parent, all)
	member, login := governanceMember(t, ctx, f.Runtime, parent, "集团资产读者")
	require(t, f.Runtime.AssignGovernanceRole(ctx, parent, governance.Assignment{UserID: member.ID, RoleID: governance.Auditor, ExpectedRevision: member.Revision}))
	auditor, _, err := f.Runtime.Password(ctx, member.Username)
	require(t, err)
	readReport(auditor, all)
	_, err = f.Runtime.SaveInventory(ctx, parent, "groups", "limited", 0, json.RawMessage(`{"name":"受限资产组","active":true}`), "limited")
	require(t, err)
	role, err := f.Runtime.SaveGovernanceRole(ctx, parent, governance.RoleChange{ID: "role_limited", Name: "组内报告读者", Enabled: true, AccessProfile: model.AccessProfile{AssetGroup: "limited", Permissions: []string{model.ObserveAccess, model.ReportReadAccess}}})
	require(t, err)
	require(t, f.Runtime.AssignGovernanceRole(ctx, parent, governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: auditor.CredentialRevision}))
	limited, _, err := f.Runtime.Password(ctx, member.Username)
	require(t, err)
	scoped := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es, Redis: cache}, member.Username, login)
	scoped.request("POST", "/overview", "", window, nil, 403)
	scopedSummary, err := f.Runtime.OverviewGroupAssets(ctx, limited)
	require(t, err)
	if scopedSummary != nil {
		t.Fatal("静态组读者收到了整家子公司的资产数")
	}
	scoped.request("GET", path, "", nil, nil, 403)
	readReport(limited, nil, east.TenantID, west.TenantID)
	change(eastAdmin, "revoke", 0, nil, 409)
	change(eastAdmin, "revoke", 1, nil, 200)
	change(eastAdmin, "revoke", 1, nil, 200)
	overview(map[string]int64{west.TenantID: 1, empty.TenantID: 0})
	readReport(parent, map[string]int64{west.TenantID: 1, empty.TenantID: 0}, east.TenantID)
	change(eastAdmin, "grant", 2, &until, 200)
	readReport(parent, map[string]int64{west.TenantID: 1, empty.TenantID: 0}, east.TenantID)
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE group_asset_grants SET expires_at=now()-interval '1 second' WHERE tenant_id=$1 AND recipient_id=$2`, west.TenantID, parent.TenantID)
	require(t, err)
	overview(map[string]int64{east.TenantID: 2, empty.TenantID: 0})
	readReport(parent, map[string]int64{empty.TenantID: 0}, west.TenantID, east.TenantID)
	var history struct {
		Items []store.GroupAssetGrant `json:"items"`
	}
	westAdmin.request("GET", path, "", nil, &history, 200)
	if len(history.Items) != 1 || history.Items[0].State != "expired" {
		t.Fatal("出数方看不到授权到期状态", history)
	}
	change(westAdmin, "grant", 2, &renewal, 200)
	current := map[string]int64{east.TenantID: 2, west.TenantID: 1, empty.TenantID: 0}
	overview(current)
	readReport(parent, map[string]int64{empty.TenantID: 0}, west.TenantID, east.TenantID)
	group.request("POST", "/analysis/jobs", "reopened_contributions", assistant.Request{Kind: "topic", Title: "重签后的集团资产", Timezone: "UTC", Window: window}, &job, 202)
	readReport(parent, current)
	var audits int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action LIKE 'governance.group_assets.%' AND object_id=$2`, east.TenantID, parent.TenantID).Scan(&audits))
	if audits != 3 {
		t.Fatal("授权、撤销、重签应各写一次审计", audits)
	}
	var reason string
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT reason FROM operation_audits WHERE tenant_id=$1 AND action='governance.group_assets.grant'
	 AND object_id=$2 ORDER BY id DESC LIMIT 1`, west.TenantID, parent.TenantID).Scan(&reason))
	if !strings.Contains(reason, "修订=2→3") || !strings.Contains(reason, renewal.Format(time.RFC3339Nano)) || !strings.Contains(reason, "范围=登记资产汇总") {
		t.Fatal("重签审计缺少授权范围、修订或期限", reason)
	}
}

func checkGroupAssetCounts(t *testing.T, summary *analytics.GroupAssets, want map[string]int64) {
	t.Helper()
	if summary == nil {
		if len(want) != 0 {
			t.Fatal("授权汇总缺失")
		}
		return
	}
	var total int64
	for _, n := range want {
		total += n
	}
	if len(summary.Items) != len(want) || summary.Total != total {
		t.Fatalf("授权行或合计错误：%+v，期望 %v", summary, want)
	}
	seen := map[string]bool{}
	for _, row := range summary.Items {
		n, ok := want[row.TenantID]
		if !ok || seen[row.TenantID] || row.Assets != n || row.Name == "" {
			t.Fatalf("子公司贡献错误：%+v", row)
		}
		seen[row.TenantID] = true
	}
}

func TestGroupAssetMigrationCountsExistingTenantKeys(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	db, err := sql.Open("pgx", f.OwnerDSN)
	require(t, err)
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	require(t, err)
	_, err = provider.DownTo(ctx, 105)
	require(t, err)
	tenants := []string{store.RandomID("it_sub_"), store.RandomID("it_sub_")}
	for _, id := range tenants {
		require(t, admin.Bootstrap(ctx, f.Owner, id, "历史台账", id, store.Token(), "admin"))
		_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data) VALUES
		 ($1,'assets','same','历史设备',1,false,'{}'),($1,'groups','group','登记组',1,true,'{}')`, id)
		require(t, err)
	}
	_, err = provider.Up(ctx)
	require(t, err)
	for _, id := range tenants {
		require(t, f.Runtime.TenantTx(ctx, id, func(tx pgx.Tx) error {
			var n int
			if err := tx.QueryRow(ctx, `SELECT assets FROM registered_asset_counts WHERE tenant_id=$1`, id).Scan(&n); err != nil {
				return err
			}
			if n != 1 {
				t.Fatal("迁移漏计停用登记资产或把登记组计入", n)
			}
			return nil
		}))
	}
	_, err = f.Owner.Pool.Exec(ctx, `DELETE FROM inventory_objects WHERE tenant_id=$1 AND kind='assets'`, tenants[0])
	require(t, err)
	var first, second int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT a.assets,b.assets FROM registered_asset_counts a JOIN registered_asset_counts b ON b.tenant_id=$2 WHERE a.tenant_id=$1`, tenants[0], tenants[1]).Scan(&first, &second))
	if first != 0 || second != 1 {
		t.Fatal("删除登记资产影响了其他租户的计数", first, second)
	}
}
