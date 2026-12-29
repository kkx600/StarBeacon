//go:build integration

package integration

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 告警数量需要单独授权，只包含授权生效之后的部分，撤销后立即不可读。
func TestGroupAlertsNeedTheirOwnGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	_, err := f.Owner.Pool.Exec(ctx, `REVOKE ALL ON group_alert_grants FROM starbeacon_app`)
	require(t, err)
	runtime, err := pgx.ParseConfig(f.RuntimeDSN)
	require(t, err)
	require(t, admin.CreateRuntimeRole(ctx, f.Owner, runtime.Password))
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	require(t, es.EnsurePolicy(ctx))
	parent, group := groupRiskCompany(t, f, es, "集团")
	source, issuer := groupRiskCompany(t, f, es, "子公司")
	t.Cleanup(func() { deleteTenantEvents(t, es, source.TenantID) })
	end := time.Now().UTC().Truncate(time.Second)
	w := analytics.Window{Start: end.Add(-2 * time.Hour), End: end}
	severities := []string{"critical", "high", "high", "medium", "low"}
	byIndex := map[string][]model.Alert{}
	for i := range 20 {
		at := end.Add(-time.Duration(i*5+1) * time.Minute)
		item := model.Alert{SchemaVersion: "alert.v1", EventID: fmt.Sprintf("%s_%02d", source.TenantID, i), TenantID: source.TenantID, SensorID: "sensor_group", Timestamp: at, ObservedAt: at, ReceivedAt: at, RawSHA256: control.Digest([]byte("group")), Severity: severities[i%5]}
		item.Event.Kind, item.Event.Dataset, item.Rule.ID = "alert", "suricata.alert", "1000001"
		index := sharedEventIndex(t, "alerts", at.Format("2006-01-02"))
		require(t, es.EnsureIndex(ctx, index, at.Format("2006-01-02")))
		byIndex[index] = append(byIndex[index], item)
	}
	for index, items := range byIndex {
		for _, err := range es.Bulk(ctx, index, items) {
			require(t, err)
		}
		refresh, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
		require(t, err)
		require(t, refresh.Body.Close())
	}
	require(t, f.Owner.TenantTx(ctx, source.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active,last_seen,health) VALUES($1,'sensor_group','探针','r_group',true,now(),'{"wal_pending":0}')`, source.TenantID)
		return err
	}))
	until := end.Add(time.Hour)
	change := func(path, action string, revision int64) {
		t.Helper()
		body := store.GroupGrantChange{RecipientID: parent.TenantID, Action: action, ExpectedRevision: revision}
		if action == "grant" {
			body.ExpiresAt = &until
		}
		issuer.request("POST", path, "", body, nil, 200)
	}
	path := "/overview/group-alerts/" + source.TenantID
	check := func(status string, want ...string) {
		t.Helper()
		var got store.GroupAlertCounts
		group.request("POST", path, "", w, &got, 200)
		for i, metric := range []store.GroupAlertMetric{got.Total, got.Critical, got.High, got.Medium, got.Low} {
			if metric.Status != status || (len(want) == 0) != (metric.Count == nil) || len(want) > 0 && *metric.Count != want[i] {
				t.Fatalf("第 %d 项数量或完整性不符：%+v，应为 %s %v", i, metric, status, want)
			}
		}
	}
	change(operationsGrantPath, "grant", 0)
	group.request("POST", path, "", w, nil, 404)
	change("/governance/group-alert-grants", "grant", 0)
	setStart := func(at time.Time) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, `UPDATE group_alert_grants SET effective_from=$3 WHERE tenant_id=$1 AND recipient_id=$2`, source.TenantID, parent.TenantID, at)
		require(t, err)
	}
	setStart(w.Start.Add(-time.Hour))
	check("complete", "20", "4", "8", "4", "4")
	// 授权在期间中途生效，之前的告警不计入，结果只能算已观测。
	setStart(end.Add(-25 * time.Minute))
	check("observed", "5", "1", "2", "1", "1")
	setStart(w.Start)
	require(t, f.Owner.TenantTx(ctx, source.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE sensors SET last_seen=now()-interval '1 hour' WHERE tenant_id=$1`, source.TenantID)
		return err
	}))
	check("observed", "20", "4", "8", "4", "4")
	got, err := f.Runtime.GroupAlerts(ctx, nil, parent, source.TenantID, w)
	require(t, err)
	if got.Total.Status != "unknown" || got.Total.Count != nil {
		t.Fatal("检索不可用时给出了数量", got)
	}
	issuer.request("POST", "/overview/group-alerts/"+parent.TenantID, "", w, nil, 404)
	change("/governance/group-alert-grants", "revoke", 1)
	group.request("POST", path, "", w, nil, 404)
}
