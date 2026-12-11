//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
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

const operationsGrantPath = "/governance/group-operations-grants"
const operationsPath = "/overview/group-operations"

func expectGroupOperations(t *testing.T, client *liveHTTP, tenant string, w analytics.Window, overdue, open, legacy string) {
	t.Helper()
	var raw map[string]json.RawMessage
	client.request("POST", operationsPath+"/"+tenant, "", w, &raw, 200)
	var window analytics.Window
	require(t, json.Unmarshal(raw["window"], &window))
	if len(raw) != 4 || !window.Start.Equal(w.Start) || !window.End.Equal(w.End) {
		t.Fatal("集团响应的字段或统计期间不符", raw)
	}
	for key, want := range map[string]string{"overdue": overdue, "open": open, "unverified": legacy} {
		var metric map[string]json.RawMessage
		require(t, json.Unmarshal(raw[key], &metric))
		status, count := `"observed"`, `"`+want+`"`
		if want == "" {
			status, count = `"unknown"`, "null"
		} else if key == "overdue" {
			status = `"complete"`
		}
		if len(metric) != 2 || string(metric["status"]) != status || string(metric["count"]) != count {
			t.Fatal(key, "对外数量或完整性不符", string(raw[key]), status, count)
		}
	}
}

// 使用真实签发接口，把委托生效时间移到既有业务夹具的期初。
func shareOperationsFixture(t *testing.T, f *isolatedDatabase, es *store.Elasticsearch, issuer *liveHTTP, tenant string, start time.Time) (model.Principal, *liveHTTP) {
	t.Helper()
	parent, client := groupRiskCompany(t, f, es, "集团对账")
	expiry := time.Now().Add(time.Hour)
	issuer.request("POST", operationsGrantPath, "", store.GroupGrantChange{RecipientID: parent.TenantID, Action: "grant", ExpiresAt: &expiry}, nil, 200)
	_, err := f.Owner.Pool.Exec(t.Context(), `UPDATE group_operations_grants SET effective_from=$3 WHERE tenant_id=$1 AND recipient_id=$2`, tenant, parent.TenantID, start)
	require(t, err)
	return parent, client
}

func TestGroupOperationsGrantAndPermissions(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	// 模拟先迁移、后创建运行角色的新安装，避免复用验收机既有角色掩盖漏授表权限。
	_, err := f.Owner.Pool.Exec(ctx, `REVOKE ALL ON group_operations_grants FROM starbeacon_app`)
	require(t, err)
	runtime, err := pgx.ParseConfig(f.RuntimeDSN)
	require(t, err)
	require(t, admin.CreateRuntimeRole(ctx, f.Owner, runtime.Password))
	parent, group := groupRiskCompany(t, f, nil, "集团")
	source, issuer := groupRiskCompany(t, f, nil, "子公司")
	_, foreign := groupRiskCompany(t, f, nil, "其他集团")
	until := time.Now().UTC().Add(time.Hour)
	change := func(path, action string, rev int64, expiry *time.Time) store.GroupGrant {
		t.Helper()
		var g store.GroupGrant
		issuer.request("POST", path, "", store.GroupGrantChange{RecipientID: parent.TenantID, Action: action, ExpectedRevision: rev, ExpiresAt: expiry}, &g, 200)
		return g
	}
	member, password := governanceMember(t, ctx, f.Owner, parent, "ops_read_"+parent.TenantID)
	login := func() *liveHTTP {
		return authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, member.Username, password)
	}
	observer := login()
	check := func(end time.Time, shared bool) analytics.Window {
		t.Helper()
		w := analytics.Window{Start: end.Add(-time.Hour), End: end}
		var list struct {
			Window analytics.Window    `json:"window"`
			Items  []map[string]string `json:"items"`
		}
		observer.request("POST", operationsPath, "", w, &list, 200)
		if list.Items == nil || !list.Window.End.Equal(end) || !list.Window.Start.Equal(w.Start) {
			t.Fatal("清单缺失或期间错误", list)
		}
		if !shared {
			if len(list.Items) != 0 {
				t.Fatal("未授权时仍可列出", list)
			}
			observer.request("POST", operationsPath+"/"+source.TenantID, "", w, nil, 404)
			return w
		}
		if len(list.Items) != 1 || len(list.Items[0]) != 2 || list.Items[0]["tenant_id"] != source.TenantID || list.Items[0]["name"] != "子公司" {
			t.Fatal("公司身份不符或返回多余字段", list)
		}
		expectGroupOperations(t, observer, source.TenantID, w, "0", "", "")
		return w
	}
	change("/governance/group-asset-grants", "grant", 0, &until)
	change("/governance/group-risk-grants", "grant", 0, &until)
	change(impactGrantsPath, "grant", 0, &until)
	check(time.Now(), false)
	first := change(operationsGrantPath, "grant", 0, &until)
	if first.EffectiveFrom == nil {
		t.Fatal("缺少生效时点")
	}
	check(first.EffectiveFrom.Add(-time.Nanosecond), false)
	w := check(*first.EffectiveFrom, true)
	later := until.Add(time.Hour)
	renew := change(operationsGrantPath, "grant", 1, &later)
	if renew.EffectiveFrom == nil || !renew.EffectiveFrom.Equal(*first.EffectiveFrom) {
		t.Fatal("续期改变了原授权起点", renew)
	}
	check(w.End, true)
	foreign.request("POST", operationsPath+"/"+source.TenantID, "", w, nil, 404)
	observer.request("GET", operationsGrantPath, "", nil, nil, 403)
	observer.request("POST", "/overview/overdue-tasks", "", w, nil, 403)
	group.request("POST", operationsPath, "", analytics.Window{Start: w.Start, End: later}, nil, 400)
	require(t, f.Runtime.TenantTx(ctx, parent.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE group_operations_grants SET revoked_at=now() WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID)
		if err == nil && tag.RowsAffected() != 0 {
			t.Fatal("接收方改写了授权")
		}
		return err
	}))

	lock, err := f.Owner.Pool.Begin(ctx)
	require(t, err)
	defer lock.Rollback(ctx)
	_, err = lock.Exec(ctx, `LOCK TABLE incident_tasks IN ACCESS EXCLUSIVE MODE`)
	require(t, err)
	readCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := f.Runtime.GroupOperations(readCtx, nil, parent, source.TenantID, w); result <- err }()
	eventually(t, readCtx, "已进入子公司任务读取", func() bool {
		var waiting bool
		err := f.Owner.Pool.QueryRow(readCtx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'WITH versions AS (%incident_tasks%')`).Scan(&waiting)
		return err == nil && waiting
	})
	change(operationsGrantPath, "revoke", 2, nil)
	require(t, lock.Commit(ctx))
	if err := <-result; !errors.Is(err, governance.ErrMissing) {
		t.Fatal("撤销后仍返回统计", err)
	}
	check(w.End, false)
	change(operationsGrantPath, "grant", 3, &later)
	check(w.End, false)
	w = check(time.Now(), true)
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE group_operations_grants SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID)
	require(t, err)
	check(w.End, false)
	change(operationsGrantPath, "grant", 4, &until)
	check(w.End, false)
	w = check(time.Now(), true)
	_, err = f.Runtime.SaveInventory(ctx, parent, "groups", "limited", 0, json.RawMessage(`{"name":"组内","active":true}`), "limited")
	require(t, err)
	role, err := f.Runtime.SaveGovernanceRole(ctx, parent, governance.RoleChange{ID: "role_ops_limited", Name: "组内观测", Enabled: true, AccessProfile: model.AccessProfile{AssetGroup: "limited", Permissions: []string{model.ObserveAccess}}})
	require(t, err)
	require(t, f.Runtime.AssignGovernanceRole(ctx, parent, governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: member.Revision}))
	limited := login()
	limited.request("POST", operationsPath, "", w, nil, 403)
	limited.request("POST", operationsPath+"/"+source.TenantID, "", w, nil, 403)
	var audits int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND object_id=$2 AND action LIKE 'governance.group_operations.%'`, source.TenantID, parent.TenantID).Scan(&audits))
	if audits != 5 {
		t.Fatal("签发、续期、撤销及重签的审计数错误", audits)
	}
}
