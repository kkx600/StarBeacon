//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
)

func TestLateBusinessImpactRestatesOccurrenceDayInOneDraft(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	tenant, pw := store.RandomID("it_revised_assets_"), store.Token()
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "补录业务中断", tenant, pw, "admin"))
	u, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	api := &platform.API{DB: f.Runtime, ES: es}
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, api, tenant, pw)
	today := time.Now().UTC().Truncate(24 * time.Hour)
	day := today.AddDate(0, 0, -2)
	w := analytics.Window{Start: day, End: day.AddDate(0, 0, 1)}
	at := day.Add(12 * time.Hour)
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, sql, args...)
		require(t, err)
	}
	exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,'mirror','镜像','reg_mirror',true)`, tenant)
	exec(`INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at)
	 VALUES($1,'mirror','eve','default','mirror','reg_mirror','office','办公网',$2,'active',1,100,8192,$3)`, tenant, u.ID, day)
	var triggers, proofs []model.Alert
	for i := 1; i <= 2; i++ {
		host, addr, up := fmt.Sprintf("host_%d", i), fmt.Sprintf("192.0.2.%d", i), fmt.Sprintf("down_%d", i)
		asset := inventory.Asset{Name: host, Active: true, Lifecycle: inventory.InUse, Criticality: "critical", BusinessID: "billing", NetworkDomain: "office", Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{addr}}}, EDR: &inventory.EDRBinding{SensorID: "monitor", RegistrationID: "reg_monitor", ConnectorID: "plugin", DeviceID: "device", HostID: host, ConfigSHA256: strings.Repeat("c", 64)}}
		raw, err := json.Marshal(asset)
		require(t, err)
		exec(`INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data,created_at,updated_at) VALUES($1,'assets',$2,$2,1,true,$3,$4,$4)`, tenant, host, raw, day)
		a := model.Alert{TenantID: tenant, SensorID: "mirror", RegistrationID: "reg_mirror", SourceGenerationID: "generation", EventID: store.RandomID("evt_"), Timestamp: at, ObservedAt: at, ReceivedAt: at}
		a.Event.Kind, a.Event.Dataset = "alert", "suricata.eve"
		a.Event.Original = fmt.Sprintf(`{"timestamp":%q,"event_type":"alert","src_ip":%q,"dest_ip":"203.0.113.9","alert":{"severity":2,"signature_id":123}}`, at.Format(time.RFC3339Nano), addr)
		a.RawSHA256 = control.Digest([]byte(a.Event.Original))
		triggers = append(triggers, normalizedReportAlert(t, a))
		raw, err = json.Marshal(map[string]any{"@timestamp": at, "host": map[string]string{"id": host}, "service": map[string]string{"id": "billing"}, "monitor": map[string]string{"id": "probe", "ip": addr, "status": "down", "type": "http"}})
		require(t, err)
		payload, err := json.Marshal(contract.DeviceAlertRecord{PluginID: "plugin", PluginName: "业务监测", DeviceID: "device", Alert: contract.DeviceAlert{ID: up, Time: at, Severity: "high", Name: "业务中断", HostID: host, Raw: raw}})
		require(t, err)
		p := model.Alert{TenantID: tenant, SensorID: "monitor", RegistrationID: "reg_monitor", SourceGenerationID: "plugin", EventID: contract.DeviceAlertID(tenant, "reg_monitor", "plugin", "device", up), Timestamp: at, ObservedAt: today, ReceivedAt: today, RawSHA256: control.Digest(raw)}
		p.Event.Kind, p.Event.Dataset, p.Event.Original = "alert", "设备告警 · 业务监测", string(payload)
		proofs = append(proofs, normalizedReportAlert(t, p))
	}
	require(t, es.EnsurePolicy(ctx))
	index := func(received time.Time, events []model.Alert) {
		t.Helper()
		date := received.Format(time.DateOnly)
		name := sharedEventIndex(t, "alerts", date)
		require(t, es.EnsureIndex(ctx, name, date))
		for _, err := range es.Bulk(ctx, name, events) {
			require(t, err)
		}
		res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(name))
		require(t, err)
		require(t, res.Body.Close())
	}
	index(day, triggers)
	var parent assistant.Job
	client.request("POST", "/analysis/jobs", "day_initial", assistant.Request{Kind: "daily", Period: day.Format(time.DateOnly), Timezone: "UTC"}, &parent, 202)
	publish := func(id string) {
		t.Helper()
		for i, action := range []string{"submit", "approve", "publish"} {
			client.request("POST", "/analysis/jobs/"+id+"/publication", "", store.ReportPublicationChange{Action: action, ExpectedRevision: int64(i)}, nil, 200)
		}
	}
	publish(parent.ID)
	index(today, proofs)
	assessmentPath := func(i int) string {
		return "/alerts/" + triggers[i].EventID + "/assessment?sha256=" + triggers[i].RawSHA256
	}
	for i, p := range proofs {
		change := assessment.Change{Spec: assessment.Spec{Status: "closed", Verdict: "confirmed", Outcome: "success", Note: "核对该节点的独立业务不可用原文", Evidence: []string{p.EventID}}}
		for range 2 {
			client.request("POST", assessmentPath(i), fmt.Sprintf("outage_review_%d", i), change, nil, 200)
		}
	}
	readImpact := func(window analytics.Window) analytics.ImpactPage {
		t.Helper()
		var result analytics.ImpactPage
		client.request("POST", "/overview/asset-impact", "", analytics.ImpactQuery{CoverageQuery: analytics.CoverageQuery{Window: window}}, &result, 200)
		return result
	}
	actual := readImpact(w)
	if actual.Confirmed != 2 || actual.Pending != 0 || len(actual.Items) != 2 || actual.Items[0].Basis != "service" || !actual.Items[0].At.Equal(at) {
		t.Fatalf("事发日报告期未确认两台业务中断 %+v", actual)
	}
	if current := readImpact(analytics.Window{Start: today, End: time.Now().UTC()}); current.Confirmed != 0 {
		t.Fatal("补录日重复计入业务影响")
	}
	sweep := func() { t.Helper(); _, err := api.SweepReportRevisions(ctx, ""); require(t, err) }
	sweep()
	sweep()
	child := func(id string, want int) assistant.Job {
		t.Helper()
		var ids []string
		require(t, f.Owner.Pool.QueryRow(ctx, `SELECT coalesce(array_agg(id),'{}') FROM analysis_jobs WHERE tenant_id=$1 AND source_report_id=$2`, tenant, id).Scan(&ids))
		if len(ids) != 1 {
			t.Fatalf("同一轮补录应生成一份草稿，实际 %d", len(ids))
		}
		job, err := f.Runtime.ReportForDownload(ctx, u, ids[0])
		require(t, err)
		if job.ReportImpact == nil || job.ReportImpact.Confirmed != want || job.RevisionReason != "assets" || job.Result.Code != "statistics_only" || job.Evidence.AlertsComplete() {
			t.Fatal("资产修订的冻结结果或告警缺口说明错误", job.RevisionReason, job.ReportImpact)
		}
		return job
	}
	first := child(parent.ID, 2)
	original, err := f.Runtime.ReportForDownload(ctx, u, parent.ID)
	require(t, err)
	if original.ReportImpact == nil || original.ReportImpact.Confirmed != 0 || original.ReportImpact.Related != 2 {
		t.Fatal("补录改写了原日报")
	}
	publish(first.ID)
	// 后续人工纠正也按事发日。已发布的旧祖先不重复生成草稿。
	client.request("POST", assessmentPath(0), "correct_impact", assessment.Change{ExpectedRevision: 1, Spec: assessment.Spec{Status: "closed", Verdict: "false_positive", Outcome: "unknown", Note: "人工复核并撤回关联", Evidence: []string{}}}, nil, 200)
	sweep()
	sweep()
	_ = child(parent.ID, 2)
	next := child(first.ID, 1)
	if next.Revision <= first.Revision || next.SourceReportRevision != first.Revision {
		t.Fatal("后续修订没有跟随已发布版本")
	}
}
