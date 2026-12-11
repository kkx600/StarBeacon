//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/accounts"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/incident"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestOverviewOverdueTasksAtPeriodEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_due_"), store.RandomID("it_due_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "逾期任务验收", name, password, "admin"))
	}
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "逾期任务验收", tenant+"_read", password, "viewer"))
	user, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	active := true
	member, err := f.Runtime.CreateUser(ctx, user, "due_member", accounts.Create{Username: tenant + "_ops", Password: password, Role: "viewer", Active: &active, IncidentAccess: &active})
	require(t, err)
	login := func(name string) *liveHTTP {
		return authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime}, name, password)
	}
	client, investigator, viewer, foreign := login(tenant), login(member.Username), login(tenant+"_read"), login(other)
	var parent incident.Record
	client.request("POST", "/incidents", "due_case", incident.Create{Spec: incident.Spec{Title: "截止时间核对", Category: "other", Severity: "high", Status: "open", Summary: "复核期末的调查任务", OwnerID: user.ID}, Alerts: []incident.AlertRef{}}, &parent, 200)
	root := "/incidents/" + parent.ID + "/tasks"
	create := func(key string, due *time.Time) incident.TaskRecord {
		var r incident.TaskRecord
		client.request("POST", root, key, incident.TaskCreate{IncidentRevision: parent.Revision, Spec: incident.TaskSpec{Title: key, Description: "核对截止时间", Priority: "medium", Status: "open", DueAt: due}}, &r, 200)
		return r
	}
	change := func(before incident.TaskRecord, key, status string, due *time.Time) incident.TaskRecord {
		spec := before.Spec
		spec.Status, spec.DueAt, spec.AssigneeID = status, due, user.ID
		spec.Resolution = ""
		if status == "completed" || status == "cancelled" {
			spec.Resolution = "已核对任务并记录结果"
		}
		var r incident.TaskRecord
		client.request("POST", root+"/"+before.ID, key, incident.TaskChange{IncidentRevision: parent.Revision, ExpectedRevision: before.Revision, Spec: spec, Note: "记录期末验收变更"}, &r, 200)
		return r
	}
	past, future := time.Now().UTC().Add(-48*time.Hour), time.Now().UTC().Add(48*time.Hour)
	carried := create("due_carried", &past)
	done, postponed, cancelled := create("due_done", &past), create("due_postponed", &past), create("due_cancelled", &past)
	create("due_unset", nil)
	carried = change(carried, "due_work", "in_progress", &past)
	done = change(done, "due_finish", "completed", &past)
	change(postponed, "due_extend", "open", &future)
	cancelled = change(cancelled, "due_cancel", "cancelled", &past)
	const path = "/overview/overdue-tasks"
	q := analytics.OverdueTasksQuery{Window: analytics.Window{Start: carried.CreatedAt.Add(time.Nanosecond), End: cancelled.RecordedAt.Add(time.Nanosecond)}}
	var page analytics.OverdueTasksPage
	investigator.request("POST", path, "", q, &page, 200)
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != carried.ID || page.Items[0].Revision != carried.Revision ||
		page.Items[0].Status != "in_progress" || page.Items[0].AssigneeName != user.Username || !page.Items[0].DueAt.Before(q.Start) {
		t.Fatal("期初遗留、已办结、取消或延期统计错误", page)
	}
	viewer.request("POST", path, "", q, nil, 403)
	_, group := shareOperationsFixture(t, f, nil, client, tenant, q.Start)
	expectGroupOperations(t, group, tenant, q.Window, "1", "", "")
	var empty analytics.OverdueTasksPage
	foreign.request("POST", path, "", q, &empty, 200)
	if empty.Total != 0 || empty.Items == nil || empty.Snapshot == page.Snapshot {
		t.Fatal("租户任务混入", empty)
	}
	q.Snapshot = page.Snapshot
	foreign.request("POST", path, "", q, nil, 409)
	reopened := change(done, "due_reopen", "open", &past)
	investigator.request("POST", path, "", q, &page, 200)
	if page.Total != 1 {
		t.Fatal("期末以后重开改写了历史清单", page)
	}
	check := q
	check.Snapshot = ""
	check.End = done.RecordedAt
	client.request("POST", path, "", check, &page, 200)
	if page.Total != 4 {
		t.Fatal("恰在期末提交的办结修订混入上期", page)
	}
	check.End = reopened.RecordedAt.Add(time.Nanosecond)
	client.request("POST", path, "", check, &page, 200)
	if page.Total != 2 {
		t.Fatal("重开后未重新计入", page)
	}

	// 受控目录夹具覆盖纳秒截止以及只剩当前目录、历史修订缺失的留存边界。
	seed := func(id string, due, recorded time.Time, rev int64) {
		r := carried
		r.ID, r.Revision, r.RecordedAt, r.Spec.DueAt = id, rev, recorded, &due
		raw, err := json.Marshal(r)
		require(t, err)
		_, err = f.Owner.Pool.Exec(ctx, `INSERT INTO incident_tasks(tenant_id,incident_id,id,revision,state,record,created_at,expires_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, tenant, parent.ID, id, rev, r.Spec.Status, raw, r.CreatedAt, r.ExpiresAt)
		require(t, err)
	}
	seed("due_exact", q.End, carried.RecordedAt, 1)
	seed("due_one_ns_before", q.End.Add(-time.Nanosecond), carried.RecordedAt, 1)
	client.request("POST", path, "", q, nil, 409)
	q.Snapshot = ""
	client.request("POST", path, "", q, &page, 200)
	if page.Total != 2 || len(page.Items) != 2 || page.Items[1].ID != "due_one_ns_before" {
		t.Fatal("截止边界丢失纳秒精度", page)
	}
	seed("due_missing_history", past, reopened.RecordedAt, 2)
	expectGroupOperations(t, group, tenant, q.Window, "", "", "")
	client.request("POST", path, "", q, nil, 422)
	scoped := user
	scoped.Access = &model.AccessProfile{Permissions: []string{model.IncidentAccess}, AssetGroup: "group"}
	if _, err = f.Runtime.OverdueTasks(ctx, scoped, q); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatal("资产组读取了租户调查任务", err)
	}
	old, _, err := f.Runtime.Password(ctx, member.Username)
	require(t, err)
	off := false
	_, err = f.Runtime.ChangeUser(ctx, user, member.ID, "due_revoke", accounts.Change{ExpectedRevision: member.Revision, Role: "viewer", Active: &active, IncidentAccess: &off})
	require(t, err)
	if _, err = f.Runtime.OverdueTasks(ctx, old, q); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatal("撤权后仍能读取任务", err)
	}
}
