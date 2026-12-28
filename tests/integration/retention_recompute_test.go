//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/retention"
	"github.com/kkx600/StarBeacon/internal/store"
)

func publishRetention(t *testing.T, ctx context.Context, db *store.Postgres, user model.Principal, category string, days int, revision int64) retention.Preview {
	t.Helper()
	candidate := retention.Candidate{Category: category, Days: days, ExpectedRevision: revision, ApplyMode: retention.ApplyExisting}
	preview, err := db.PreviewRetention(ctx, user, candidate)
	require(t, err)
	_, _, err = db.SaveRetention(ctx, user, retention.Change{PreviewID: preview.ID, Candidate: candidate}, store.RandomID("ret_"))
	require(t, err)
	return preview
}

// 每个分类都执行一次，确认公式引用的表和字段真实存在，并且只改本组织的记录。
func TestRetentionRecomputeCoversEveryCategoryWithinTheTenant(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 90*time.Second)
	defer stop()
	db := newIsolatedDatabase(t, ctx)
	tenant, foreign := store.RandomID("it_recompute_"), store.RandomID("it_recompute_")
	password := store.Token()
	users := map[string]model.Principal{}
	for _, id := range []string{tenant, foreign} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "留存重算夹具", id, password, "admin"))
		user, _, err := db.Runtime.Password(ctx, id)
		require(t, err)
		users[id] = user
		// 三条审计分别在 1、40、100 天前，另有一份回收中的规则和已停用的查询保持各自的公式。
		for _, age := range []int{1, 40, 100} {
			_, err := db.Owner.Pool.Exec(ctx, `INSERT INTO operation_audits(tenant_id,user_id,action,object_id,request_id,source_ip,user_agent,created_at,expires_at)
				VALUES($1,$2,'fixture','object',$3,'','',now()-make_interval(days=>$4),now()-make_interval(days=>$4)+interval '180 days')`, id, user.ID, fmt.Sprint("age_", age), age)
			require(t, err)
		}
	}
	user := users[tenant]
	preview := publishRetention(t, ctx, db.Runtime, user, "operations", 60, 1)
	if preview.ExistingUnmodified || preview.Impact == nil || preview.Impact.Records < 3 || preview.Impact.ExpiringRecords != 1 {
		t.Fatalf("影响预览不正确 %+v", preview.Impact)
	}
	for _, category := range retention.Catalog() {
		if category.ID != "operations" {
			publishRetention(t, ctx, db.Runtime, user, category.ID, 60, 1)
		}
	}
	require(t, db.Runtime.AdvanceRetention(ctx, nil, 60*time.Second))
	policies, err := db.Runtime.RetentionPolicies(ctx, tenant)
	require(t, err)
	for _, policy := range policies {
		if policy.Days != 60 || policy.Recompute == nil || policy.Recompute.State != "completed" || policy.Recompute.FinishedAt == nil || policy.Category == "operations" && policy.Recompute.Records < 3 {
			t.Errorf("%s 没有完成重算 %+v", policy.Category, policy.Recompute)
		}
	}
	expiring := func(id string) (count int) {
		require(t, db.Runtime.TenantTx(ctx, id, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='fixture' AND expires_at<=now()`, id).Scan(&count)
		}))
		return count
	}
	if expiring(tenant) != 1 || expiring(foreign) != 0 {
		t.Fatal("到期时间没有按组织重算", expiring(tenant), expiring(foreign))
	}
	// 延长期限同样按记录时间计算，已到期但尚未清理的记录恢复保留。
	publishRetention(t, ctx, db.Runtime, user, "operations", 365, 2)
	require(t, db.Runtime.AdvanceRetention(ctx, nil, 30*time.Second))
	if expiring(tenant) != 0 {
		t.Fatal("延长后记录仍然到期")
	}
	// 应用账号不能绕过函数直接改写历史，也不能传入未登记的范围。
	for _, sql := range []string{`UPDATE operation_audits SET expires_at=now()`, `SELECT * FROM public.retained_records()`, `SELECT public.recompute_retention('operations',0,100)`} {
		if err := db.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql); return err }); err == nil {
			t.Error("应用账号执行了不允许的语句", sql)
		}
	}
}

// 共享索引中两个组织使用同一原始期限：一个缩短、一个延长、一个不变，各自只影响自己的事件。
func TestRetentionRecomputeKeepsSharedIndicesPerTenant(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
	defer stop()
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	day := 24 * time.Hour
	now := time.Now().UTC()
	// 原始期限取其他用例不会使用的天数；旧索引已过原定删除时间，新索引仍在期限内。
	const planned = 37
	shorter, longer, same := store.RandomID("it_short_"), store.RandomID("it_long_"), store.RandomID("it_same_")
	aged, recent := now.Add(-(planned+3)*day).Truncate(day), now.Add(-20*day).Truncate(day)
	indices := []string{}
	for _, start := range []time.Time{aged, recent} {
		index := "sb-v2-alerts-r37-d" + start.Format("2006.01.02")
		indices = append(indices, index)
		require(t, es.EnsureIndex(ctx, index, start.Format("2006-01-02")))
		var items []model.Alert
		for _, tenant := range []string{shorter, longer, same} {
			var alert model.Alert
			raw, err := json.Marshal(map[string]any{"schema_version": "1.0", "event_id": store.RandomID("event_"), "tenant_id": tenant, "sensor_id": "sensor", "sensor_registration_id": "registration", "source_generation_id": "generation",
				"source_offset": "1", "sequence": "1", "raw_sha256": control.Digest([]byte(tenant + index)), "@timestamp": start.Add(time.Hour), "observed_at": start.Add(time.Hour), "received_at": start.Add(time.Hour)})
			require(t, err)
			require(t, json.Unmarshal(raw, &alert))
			items = append(items, alert)
		}
		for _, err := range es.Bulk(ctx, index, items) {
			require(t, err)
		}
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := es.API.Indices.Delete(indices, es.API.Indices.Delete.WithContext(clean))
		require(t, err)
		res.Body.Close()
	}()
	res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(indices...), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	res.Body.Close()
	count := func(tenant string) string {
		var out []string
		for _, index := range indices {
			res, err := es.API.Count(es.API.Count.WithIndex(index), es.API.Count.WithBody(strings.NewReader(`{"query":{"term":{"tenant_id":"`+tenant+`"}}}`)), es.API.Count.WithContext(ctx))
			require(t, err)
			var body struct{ Count int }
			require(t, json.NewDecoder(res.Body).Decode(&body))
			res.Body.Close()
			out = append(out, fmt.Sprint(body.Count))
		}
		return strings.Join(out, ",")
	}
	if expiring, err := es.ExpiringEvents(ctx, shorter, "alerts", 10); err != nil || expiring != 2 {
		t.Fatal("超期事件统计不正确", expiring, err)
	}
	targets := []store.RetentionTenant{{Tenant: shorter, Days: 10, AppliedAt: now}, {Tenant: longer, Days: 90, AppliedAt: now}}
	deleted, err := es.EnforceRetention(ctx, "alerts", targets, now)
	require(t, err)
	if deleted[shorter] != 2 || deleted[longer] != 0 || count(shorter) != "0,0" || count(longer) != "1,1" || count(same) != "0,1" {
		t.Fatalf("各组织的事件没有按自己的期限处理 %v 缩短 %s 延长 %s 不变 %s", deleted, count(shorter), count(longer), count(same))
	}
	// 索引放宽后仍可写入，重复执行没有新的改动；到达延长后的期限时删除该组织的事件。
	es, err = store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsureIndex(ctx, indices[1], recent.Format("2006-01-02")))
	if again, err := es.EnforceRetention(ctx, "alerts", targets, now); err != nil || len(again) > 1 || again[shorter] != 0 {
		t.Fatal("重复执行产生了改动", again, err)
	}
	for _, step := range []struct{ after, want int64 }{{60, 1}, {95, 1}} {
		if final, err := es.EnforceRetention(ctx, "alerts", targets, now.Add(time.Duration(step.after)*day)); err != nil || final[longer] != step.want {
			t.Fatal("延长的期限到达后没有删除", step.after, final, err)
		}
	}
}
