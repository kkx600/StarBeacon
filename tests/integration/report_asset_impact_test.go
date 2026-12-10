//go:build integration

package integration

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/normalize"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// 报告同时读取索引聚合和原始证据。夹具经生产归一化生成两者，避免手写投影与原文不同。
func normalizedReportAlert(t *testing.T, a model.Alert) model.Alert {
	t.Helper()
	hash, err := hex.DecodeString(a.RawSHA256)
	require(t, err)
	r := sensorv1.EventRecord{EventId: a.EventID, SourceGenerationId: a.SourceGenerationID, Payload: []byte(a.Event.Original), RawSha256: hash, ObservedAt: timestamppb.New(a.ObservedAt)}
	if strings.HasPrefix(a.Event.Dataset, "设备告警 · ") {
		r.PayloadSchema = contract.DeviceAlertSchema
	}
	doc, err := normalize.Normalize(a.TenantID, a.SensorID, a.RegistrationID, &r, a.ReceivedAt)
	require(t, err)
	return doc
}

func TestReportAssetImpactAcrossCalendarPeriods(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	tenant, password := store.RandomID("it_report_assets_"), store.Token()
	require(t, admin.Bootstrap(ctx, f.Owner, tenant, "资产报告验收", tenant, password, "admin"))
	u, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	api := &platform.API{DB: f.Runtime, ES: es}
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, api, tenant, password)
	now := time.Now().UTC()
	month := time.Date(now.Year(), now.Month()-1, 1, 0, 0, 0, 0, time.UTC)
	monday := month.AddDate(0, 0, (8-int(month.Weekday()))%7)
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, sql, args...)
		require(t, err)
	}
	exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,'mirror','镜像','reg_mirror',true)`, tenant)
	exec(`INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at)
	 VALUES($1,'mirror','eve','default','mirror','reg_mirror','office','镜像',$2,'active',1,100,8192,$3)`, tenant, u.ID, month)
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("业务节点%d", i)
		asset := inventory.Asset{Name: name, Active: true, Lifecycle: inventory.InUse, Criticality: "normal", NetworkDomain: "office", Interfaces: []inventory.Interface{{Name: "eth0", IPs: []string{fmt.Sprintf("192.0.2.%d", i)}}}}
		raw, err := json.Marshal(asset)
		require(t, err)
		exec(`INSERT INTO inventory_objects(tenant_id,kind,id,name,revision,active,data,created_at,updated_at) VALUES($1,'assets',$2,$3,1,true,$4,$5,$5)`, tenant, fmt.Sprintf("node_%d", i), name, raw, month)
	}
	require(t, es.EnsurePolicy(ctx))
	// 周一只有一台，周二六台中包含周一的同一台。整期是六台。
	for day, count := range []int{1, 6} {
		at := monday.AddDate(0, 0, day).Add(12 * time.Hour)
		date := at.Format("2006-01-02")
		index := sharedEventIndex(t, "alerts", date)
		require(t, es.EnsureIndex(ctx, index, date))
		var alerts []model.Alert
		for i := 1; i <= count; i++ {
			a := model.Alert{TenantID: tenant, SensorID: "mirror", RegistrationID: "reg_mirror", EventID: store.RandomID("evt_"), SourceGenerationID: "generation", Timestamp: at, ObservedAt: at, ReceivedAt: at}
			a.Source.IP, a.Destination.IP = fmt.Sprintf("192.0.2.%d", i), "203.0.113.9"
			a.Event.Kind, a.Event.Dataset = "alert", "suricata.eve"
			a.Event.Original = fmt.Sprintf(`{"timestamp":%q,"event_type":"alert","src_ip":%q,"dest_ip":%q,"alert":{"severity":2,"signature_id":123}}`, at.Format(time.RFC3339Nano), a.Source.IP, a.Destination.IP)
			a.RawSHA256 = control.Digest([]byte(a.Event.Original))
			alerts = append(alerts, normalizedReportAlert(t, a))
		}
		for _, err := range es.Bulk(ctx, index, alerts) {
			require(t, err)
		}
		res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index))
		require(t, err)
		require(t, res.Body.Close())
	}
	var last assistant.Job
	for _, kind := range []string{"daily", "weekly", "monthly", "topic"} {
		in := assistant.Request{Kind: kind, Timezone: "UTC", Period: monday.Format("2006-01-02")}
		if kind == "topic" {
			in.Period, in.Title = "", "业务节点核对"
			in.Window = analytics.Window{Start: monday, End: monday.AddDate(0, 0, 2)}
		}
		var job assistant.Job
		client.request("POST", "/analysis/jobs", "assets_"+kind, in, &job, 202)
		last, err = f.Runtime.ReportForDownload(ctx, u, job.ID)
		require(t, err)
		want := 6
		if kind == "daily" {
			want = 1
		}
		r := last.ReportImpact
		if r == nil || r.Incomplete || r.Related != want || r.Confirmed != 0 || len(r.RelatedAssets) != min(want, analytics.ReportAssetSampleLimit) {
			t.Fatalf("%s 的整期去重或打印例项不符 %+v", kind, r)
		}
		html, err := assistant.ReportHTML(last)
		require(t, err)
		if !strings.Contains(string(html), fmt.Sprintf("仅有关联告警</td><td>%d", want)) || !strings.Contains(string(html), "业务节点1") || strings.Contains(string(html), "业务节点6") {
			t.Fatal("附件统计与授权快照不符", kind)
		}
		var receipts int
		require(t, f.Owner.Pool.QueryRow(ctx, `SELECT jsonb_array_length(summary->'asset_impact_receipts'->'related_assets')
		 FROM report_risk_snapshots WHERE tenant_id=$1 AND report_id=$2 AND audience='admin' AND group_id=''`, tenant, job.ID).Scan(&receipts))
		if receipts != want {
			t.Fatal("持久快照遗漏了打印例项以外的资产", receipts)
		}
	}
	// 模拟旧登记数据缺少一次资产修订。新报告应披露缺口，重新下载原报告仍要得到原计数。
	exec(`UPDATE inventory_objects SET revision=2,updated_at=now() WHERE tenant_id=$1 AND kind='assets' AND id='node_1'`, tenant)
	var gap assistant.Job
	in := assistant.Request{Kind: "topic", Title: "历史缺口", Timezone: "UTC", Window: last.Request.Window}
	client.request("POST", "/analysis/jobs", "assets_gap", in, &gap, 202)
	incomplete, err := f.Runtime.ReportForDownload(ctx, u, gap.ID)
	require(t, err)
	html, err := assistant.ReportHTML(incomplete)
	require(t, err)
	if incomplete.ReportImpact == nil || !incomplete.ReportImpact.Incomplete || !strings.Contains(string(html), "无法核实受影响资产数量") || strings.Contains(string(html), "仅有关联告警</td>") {
		t.Fatal("缺少历史修订被显示为确数")
	}
	original, err := f.Runtime.ReportForDownload(ctx, u, last.ID)
	require(t, err)
	if original.ReportImpact == nil || original.ReportImpact.Snapshot != last.ReportImpact.Snapshot || original.ReportImpact.Related != 6 {
		t.Fatal("重新下载改写了原报告")
	}
}
