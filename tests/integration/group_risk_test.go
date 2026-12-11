//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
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

func groupRiskCompany(t *testing.T, f *isolatedDatabase, es *store.Elasticsearch, name string) (model.Principal, *liveHTTP) {
	t.Helper()
	ctx := t.Context()
	id, pw := store.RandomID("it_grisk_"), store.Token()
	require(t, admin.Bootstrap(ctx, f.Owner, id, name, id, pw, "admin"))
	actor, _, err := f.Runtime.Password(ctx, id)
	require(t, err)
	return actor, authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, id, pw)
}

func TestGroupRiskGrantCutoffAndRevocation(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	parent, group := groupRiskCompany(t, f, es, "集团")
	source, issuer := groupRiskCompany(t, f, es, "子公司")
	_, other := groupRiskCompany(t, f, es, "无委托公司")
	end := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	const settings = "/governance/group-risk-grants"
	const list = "/overview/group-risk"
	path := list + "/" + source.TenantID
	change := func(route, action string, revision int64, until *time.Time, status int) store.GroupGrant {
		t.Helper()
		var row store.GroupGrant
		issuer.request("POST", route, "", store.GroupGrantChange{RecipientID: parent.TenantID, Action: action, ExpectedRevision: revision, ExpiresAt: until}, &row, status)
		return row
	}
	check := func(at time.Time, want bool) {
		t.Helper()
		q := map[string]time.Time{"as_of": at}
		var sources struct {
			AsOf  time.Time           `json:"as_of"`
			Items []map[string]string `json:"items"`
		}
		group.request("POST", list, "", q, &sources, 200)
		if !sources.AsOf.Equal(at) || sources.Items == nil || (len(sources.Items) > 0) != want {
			t.Fatal("授权清单与统计时点不符", sources, at)
		}
		if !want {
			group.request("POST", path, "", q, nil, 404)
			return
		}
		if len(sources.Items) != 1 || len(sources.Items[0]) != 2 || sources.Items[0]["tenant_id"] != source.TenantID || sources.Items[0]["name"] != "子公司" {
			t.Fatal("授权清单超出可对账字段", sources)
		}
		var wire map[string]json.RawMessage
		group.request("POST", path, "", q, &wire, 200)
		var cutoff time.Time
		require(t, json.Unmarshal(wire["as_of"], &cutoff))
		if len(wire) != 5 || string(wire["counts_complete"]) != "false" || !cutoff.Equal(at) || string(wire["high"]) != `"0"` || string(wire["uncertain"]) != `"0"` || string(wire["history_incomplete"]) != "false" {
			t.Fatal("已核对的空队列或对外字段不符", wire)
		}
	}
	previous := time.Now().UTC().Add(-24 * time.Hour)
	change("/governance/group-asset-grants", "grant", 0, &end, 200)
	check(previous, false)
	check(time.Now().UTC(), false)
	first := change(settings, "grant", 0, &end, 200)
	if first.EffectiveFrom == nil || first.Revision != 1 {
		t.Fatal(first)
	}
	check(first.EffectiveFrom.Add(-time.Nanosecond), false)
	check(*first.EffectiveFrom, true)
	renewed := end.Add(time.Hour)
	repeated := change(settings, "grant", 0, &end, 200)
	extended := change(settings, "grant", 1, &renewed, 200)
	if repeated.EffectiveFrom == nil || extended.EffectiveFrom == nil || !extended.EffectiveFrom.Equal(*first.EffectiveFrom) || !repeated.EffectiveFrom.Equal(*first.EffectiveFrom) || extended.Revision != 2 {
		t.Fatal("续期或重试改变共享起点", repeated, extended)
	}
	check(*first.EffectiveFrom, true)
	other.request("POST", path, "", map[string]time.Time{"as_of": time.Now()}, nil, 404)
	group.request("POST", list, "", map[string]time.Time{"as_of": end}, nil, 400)
	member, password := governanceMember(t, ctx, f.Owner, parent, "group_reader_"+parent.TenantID)
	observer := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, member.Username, password)
	observer.request("GET", settings, "", nil, nil, 403)
	observer.request("POST", path, "", map[string]time.Time{"as_of": *first.EffectiveFrom}, nil, 200)
	_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data) VALUES($1,'groups','limited','受限组',1,true,'{}')`, parent.TenantID)
	require(t, err)
	role, err := f.Runtime.SaveGovernanceRole(ctx, parent, governance.RoleChange{ID: "role_group_limited", Name: "组内观测", Enabled: true, AccessProfile: model.AccessProfile{AssetGroup: "limited", Permissions: []string{model.ObserveAccess}}})
	require(t, err)
	require(t, f.Runtime.AssignGovernanceRole(ctx, parent, governance.Assignment{UserID: member.ID, RoleID: role.ID, ExpectedRevision: member.Revision}))
	limited := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, member.Username, password)
	limited.request("POST", list, "", map[string]time.Time{"as_of": *first.EffectiveFrom}, nil, 403)
	limited.request("POST", path, "", map[string]time.Time{"as_of": *first.EffectiveFrom}, nil, 403)
	require(t, f.Runtime.TenantTx(ctx, parent.TenantID, func(tx pgx.Tx) error {
		n, err := tx.Exec(ctx, `UPDATE group_risk_grants SET revoked_at=now() WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID)
		if err == nil && n.RowsAffected() != 0 {
			t.Fatal("集团能够修改子公司委托")
		}
		return err
	}))
	// 在子公司的评分查询等待期间撤销。解除表锁后，旧授权不得取回统计值。
	block, err := f.Owner.Pool.Begin(ctx)
	require(t, err)
	defer block.Rollback(ctx)
	_, err = block.Exec(ctx, `LOCK TABLE incident_changes IN ACCESS EXCLUSIVE MODE`)
	require(t, err)
	done := make(chan error, 1)
	readCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	go func() {
		_, err := f.Runtime.GroupRiskAt(readCtx, es, parent, source.TenantID, *first.EffectiveFrom, nil)
		done <- err
	}()
	eventually(t, readCtx, "风险读取已进入子公司的统计事务", func() bool {
		var blocked bool
		e := f.Owner.Pool.QueryRow(readCtx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT i.id,r.revision,%')`).Scan(&blocked)
		return e == nil && blocked
	})
	change(settings, "revoke", 2, nil, 200)
	require(t, block.Commit(ctx))
	if err := <-done; !errors.Is(err, governance.ErrMissing) {
		t.Fatal("已撤销的委托仍完成出数", err)
	}
	check(*first.EffectiveFrom, false)
	fresh := change(settings, "grant", 3, &end, 200)
	if fresh.EffectiveFrom == nil || !fresh.EffectiveFrom.After(*first.EffectiveFrom) {
		t.Fatal("重签未重设起点", fresh)
	}
	check(*first.EffectiveFrom, false)
	check(*fresh.EffectiveFrom, true)
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE group_risk_grants SET expires_at=clock_timestamp()-interval '1 microsecond' WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID)
	require(t, err)
	check(*fresh.EffectiveFrom, false)
	next := change(settings, "grant", 4, &renewed, 200)
	check(*fresh.EffectiveFrom, false)
	check(*next.EffectiveFrom, true)
	var grants struct {
		Items []store.GroupGrant `json:"items"`
	}
	issuer.request("GET", settings, "", nil, &grants, 200)
	if len(grants.Items) != 1 || grants.Items[0].EffectiveFrom == nil || !grants.Items[0].EffectiveFrom.Equal(*next.EffectiveFrom) {
		t.Fatal(grants)
	}
	var audits int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND object_id=$2 AND action LIKE 'governance.group_risk.%'`, source.TenantID, parent.TenantID).Scan(&audits))
	if audits != 5 {
		t.Fatal("签发、续期、撤销或重签的独立审计数不符", audits)
	}
}

func verifyGroupRiskObserverCounts(t *testing.T, f *isolatedDatabase, es *store.Elasticsearch, u model.Principal, adminHTTP *liveHTTP) {
	t.Helper()
	ctx := t.Context()
	parent, group := groupRiskCompany(t, f, es, "集团对账")
	observer, pw := governanceMember(t, ctx, f.Owner, u, "observer_"+u.TenantID)
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, ES: es}, observer.Username, pw)
	end := time.Now().Add(time.Hour)
	var grant store.GroupGrant
	adminHTTP.request("POST", "/governance/group-risk-grants", "", store.GroupGrantChange{RecipientID: parent.TenantID, Action: "grant", ExpiresAt: &end}, &grant, 200)
	at := time.Now().UTC().Truncate(time.Microsecond)
	window := analytics.Window{Start: at.Add(-24 * time.Hour), End: at}
	var viewer, adminView analytics.RiskPage
	client.request("POST", "/overview/incident-risk", "", window, &viewer, 200)
	adminHTTP.request("POST", "/overview/incident-risk", "", window, &adminView, 200)
	if viewer.High == adminView.High || viewer.Uncertain == adminView.Uncertain {
		t.Fatalf("夹具须实际导致两个队列均有差异，观测 %d/%d 管理 %d/%d", viewer.High, viewer.Uncertain, adminView.High, adminView.Uncertain)
	}
	var out store.GroupRiskCounts
	group.request("POST", "/overview/group-risk/"+u.TenantID, "", map[string]time.Time{"as_of": at}, &out, 200)
	if !out.AsOf.Equal(at) || out.High != viewer.High || out.Uncertain != viewer.Uncertain || out.HistoryIncomplete != viewer.HistoryIncomplete || out.CountsComplete != (viewer.AlertProgress.Complete() && !viewer.HistoryIncomplete) {
		t.Fatalf("集团与普通观测口径不符，集团 %+v，观测 %d/%d", out, viewer.High, viewer.Uncertain)
	}
	group.request("GET", "/incidents/case_cross", "", nil, nil, 404)
	t.Log("同一时点普通观测与集团的高风险/证据不足为", strconv.Itoa(out.High)+"/"+strconv.Itoa(out.Uncertain), "管理员为", strconv.Itoa(adminView.High)+"/"+strconv.Itoa(adminView.Uncertain))
}
