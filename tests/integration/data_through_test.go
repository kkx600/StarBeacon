//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 在线且没有积压的探针不影响结论，离线、积压和旧版采集器分别按各自能确认的时刻计算。
func TestOverviewDataThroughCoversEveryActiveSensor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant := store.RandomID("through_")
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "完整性", tenant, store.Token(), "admin"))
	exec := func(sql string, args ...any) {
		t.Helper()
		require(t, f.Owner.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, append([]any{tenant}, args...)...)
			return err
		}))
	}
	add := func(id, seen, health string, active bool) {
		t.Helper()
		exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active,last_seen,health) VALUES($1,$2,'探针 '||$2,'r_'||$2,$3,now()-$4::interval,$5)`, id, active, seen, health)
	}
	end := time.Now()
	check := func(complete bool, count int, first, state string, behind time.Duration) {
		t.Helper()
		got, err := f.Runtime.OverviewDataThrough(ctx, tenant, end)
		require(t, err)
		if !got.Valid(end) || got.Complete != complete || got.Count != count || count > 0 && (got.Behind[0].ID != first || got.Behind[0].State != state) {
			t.Fatalf("结论不正确：%+v", got)
		}
		if got.At != nil {
			if lag := end.Sub(*got.At); lag < behind-5*time.Second || lag > behind+15*time.Second {
				t.Fatalf("完整时刻落后 %v，应约为 %v", lag, behind)
			}
		}
	}
	check(false, 0, "", "", 0)
	add("sensor_ready", "2 seconds", `{"wal_pending":0}`, true)
	add("sensor_disabled", "20 days", `{}`, false)
	exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,'sensor_new','未接入','r_new',true)`)
	check(true, 0, "", "", 2*time.Second)
	add("sensor_legacy", "1 second", `{"wal_pending":12}`, true)
	check(false, 1, "sensor_legacy", "backlog", 10*time.Minute)
	add("sensor_backlog", "1 second", `{"wal_pending":900,"wal_oldest_at":"`+end.Add(-40*time.Minute).UTC().Format(time.RFC3339Nano)+`"}`, true)
	check(false, 2, "sensor_backlog", "backlog", 40*time.Minute)
	add("sensor_offline", "3 hours", `{"wal_pending":0}`, true)
	check(false, 3, "sensor_offline", "offline", 3*time.Hour)
	other, err := f.Runtime.OverviewDataThrough(ctx, "tenant_other", end)
	require(t, err)
	if other.At != nil {
		t.Fatal("读取了其他租户的探针")
	}
}
