//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/worker"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestAlertSourcePeriodObservedSearchableAndFrozen(t *testing.T) {
	ctx := t.Context()
	f := newIsolatedDatabase(t, ctx)
	tenant, otherTenant, password := store.RandomID("it_period_"), store.RandomID("it_period_"), store.Token()
	for _, key := range []string{tenant, otherTenant} {
		require(t, admin.Bootstrap(ctx, f.Owner, key, "告警来源验收", key, password, "admin"))
	}
	u, _, err := f.Runtime.Password(ctx, tenant)
	require(t, err)
	foreign, _, err := f.Runtime.Password(ctx, otherTenant)
	require(t, err)
	id := transport.SensorIdentity{TenantID: tenant, SensorID: "period_probe", RegistrationID: "reg_period"}
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := f.Owner.Pool.Exec(ctx, sql, args...)
		require(t, err)
	}
	end := time.Now().UTC().Truncate(time.Minute).Add(-65 * time.Minute)
	w := analytics.Window{Start: end.Add(-time.Hour), End: end}
	exec(`INSERT INTO sensors(tenant_id,id,name,registration_id,active) VALUES($1,$2,'来源夹具',$3,true)`, tenant, id.SensorID, id.RegistrationID)
	binding := strings.Repeat("a", 64)
	exec(`INSERT INTO response_plugin_assignments(tenant_id,plugin_id,sensor_id,registration_id,generation,current_artifact)
	 VALUES($1,'period_plugin',$2,$3,1,jsonb_build_object('release',jsonb_build_object('grant',jsonb_build_object('binding',jsonb_build_object('device_id','device','binding_sha256',$4::text)))))`, tenant, id.SensorID, id.RegistrationID, binding)
	exec(`INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at,binding_sha256)
	 VALUES($1,'period_src','device','period_plugin/device',$2,$3,'office','办公区设备',$4,'active',1,100,65536,$5,$6)`, tenant, id.SensorID, id.RegistrationID, u.ID, w.Start, binding)
	exec(`INSERT INTO alert_source_memberships(tenant_id,source_id,started_at) VALUES($1,'period_src',$2)`, tenant, w.Start)
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	q, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("it_period_"))
	require(t, err)
	require(t, q.Ensure(ctx, 1, 16<<20))
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		defer q.Close()
		for _, name := range bus.StreamNames() {
			require(t, q.JS.DeleteStream(clean, q.StreamName(name)))
		}
	})
	api := &platform.API{DB: f.Runtime, ES: es}
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, api, u.Username, password)
	indexer := &worker.Indexer{DB: f.Runtime, ES: es, Bus: q}
	day := end.Format(time.DateOnly)
	index := sharedEventIndex(t, "alerts", day)
	require(t, es.EnsureIndex(ctx, index, day))
	seq := uint64(0)
	record := func(id string, at time.Time, payload any, kind, schema string, original []byte) *sensorv1.EventRecord {
		t.Helper()
		raw, err := json.Marshal(payload)
		require(t, err)
		h := sha256.Sum256(raw)
		if original == nil {
			original = raw
		}
		orig := sha256.Sum256(original)
		seq++
		return &sensorv1.EventRecord{Sequence: seq, EventId: id, SourceGenerationId: "period_plugin", EventType: kind, PayloadSchema: schema, Payload: raw, PayloadSha256: h[:], RawSha256: orig[:], EventTime: timestamppb.New(at), ObservedAt: timestamppb.Now(), ContentType: "application/json"}
	}
	alert := func(up string) *sensorv1.EventRecord {
		a := contract.DeviceAlert{ID: up, Time: w.Start.Add(time.Minute), Name: "设备观测", Severity: "low", Raw: json.RawMessage(`{"fixture":true}`)}
		v := contract.DeviceAlertRecord{PluginID: "period_plugin", PluginName: "设备夹具", DeviceID: "device", Alert: a}
		return record(contract.DeviceAlertID(tenant, id.RegistrationID, v.PluginID, v.DeviceID, up), a.Time, v, "device_alert", contract.DeviceAlertSchema, a.Raw)
	}
	seal := func(ids []string) *sensorv1.EventRecord {
		v := contract.DeviceAlertPeriod{PluginID: "period_plugin", DeviceID: "device", Period: contract.AlertPeriod{Start: w.Start, End: w.End, IDs: ids}}
		return record(v.ID(tenant, id.RegistrationID), w.End, v, "alert_period", contract.AlertPeriodSchema, nil)
	}
	receive := func(records ...*sensorv1.EventRecord) []byte {
		t.Helper()
		batch := &sensorv1.EventBatch{SensorId: id.SensorID, SensorRegistrationId: id.RegistrationID, StreamId: "alerts", SchemaVersion: "1.0", ProducerEpoch: "fixture_epoch", RouteToken: "fixture", Records: records}
		contract.Seal(batch)
		require(t, contract.Validate(tenant, id.SensorID, id.RegistrationID, batch))
		permit, err := f.Runtime.ReserveDataSources(ctx, id, batch)
		require(t, err)
		raw, err := proto.Marshal(batch)
		require(t, err)
		at := time.Now().UTC()
		env := bus.Envelope{TenantID: tenant, Partition: day, Index: index, ReceivedAt: at, Batch: raw}
		require(t, q.Publish(ctx, "sb.events.alerts", batch.BatchId, env))
		require(t, f.Runtime.FinishDataSources(ctx, id, batch, permit, at))
		result, err := json.Marshal(env)
		require(t, err)
		return result
	}
	refresh := func() {
		t.Helper()
		res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index))
		require(t, err)
		require(t, res.Body.Close())
	}
	check := func(total, state string) *analytics.AlertProgress {
		t.Helper()
		var s analytics.Snapshot
		client.request("POST", "/overview", "", w, &s, 200)
		if s.Events.Total != total || s.AlertProgress == nil || s.AlertProgress.State != state {
			t.Fatalf("期望 %s／%s，实际 %s／%+v", total, state, s.Events.Total, s.AlertProgress)
		}
		return s.AlertProgress
	}
	// 第二个设备明确回报本期零条。这个可核实的空清单不应阻止第一个设备继续补送。
	exec(`INSERT INTO response_plugin_assignments(tenant_id,plugin_id,sensor_id,registration_id,generation,current_artifact)
	 SELECT tenant_id,'quiet_plugin',sensor_id,registration_id,generation,current_artifact FROM response_plugin_assignments WHERE tenant_id=$1 AND plugin_id='period_plugin'`, tenant)
	exec(`INSERT INTO ingest_sources(tenant_id,id,kind,source_key,sensor_id,registration_id,network_domain,name,owner_id,state,revision,events_per_second,bytes_per_second,verified_at,binding_sha256)
	 SELECT tenant_id,'quiet_src',kind,'quiet_plugin/device',sensor_id,registration_id,network_domain,'静默设备',owner_id,state,revision,events_per_second,bytes_per_second,verified_at,binding_sha256
	 FROM ingest_sources WHERE tenant_id=$1 AND id='period_src'`, tenant)
	exec(`INSERT INTO alert_source_memberships(tenant_id,source_id,started_at) VALUES($1,'quiet_src',$2)`, tenant, end.Add(-24*time.Hour))
	quietPeriod := func(span analytics.Window) *sensorv1.EventRecord {
		quiet := contract.DeviceAlertPeriod{PluginID: "quiet_plugin", DeviceID: "device", Period: contract.AlertPeriod{Start: span.Start, End: span.End, IDs: []string{}}}
		marker := record(quiet.ID(tenant, id.RegistrationID), span.End, quiet, "alert_period", contract.AlertPeriodSchema, nil)
		marker.SourceGenerationId = quiet.PluginID
		return marker
	}
	quietSeal := func() *sensorv1.EventRecord { return quietPeriod(w) }
	early := analytics.Window{Start: end.Add(-24 * time.Hour), End: w.Start}
	require(t, indexer.Process(ctx, receive(quietPeriod(early), quietSeal())))
	refresh()
	var list []string
	var first []*sensorv1.EventRecord
	for i := 0; i < 12; i++ {
		up := fmt.Sprintf("source-%02d", i)
		list = append(list, up)
		first = append(first, alert(up))
	}
	require(t, indexer.Process(ctx, receive(first...)))
	refresh()
	p := check("12", "pending")
	if p.Expected != 2 || p.Confirmed != 1 || len(p.Pending) != 1 || p.Pending[0].LastDelivery == nil || p.Pending[0].DeclaredThrough != nil {
		t.Fatal("仅交付时展示了周期确认", p)
	}
	var quietConfirmed bool
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT verified_at IS NOT NULL FROM alert_source_periods WHERE tenant_id=$1 AND source_id='quiet_src' AND starts_at=$2`, tenant, w.Start).Scan(&quietConfirmed))
	if !quietConfirmed {
		t.Fatal("其他来源未送齐时，零告警来源丢失自己的确认进度")
	}
	list = append(list, "late")
	marker := receive(seal(list))
	require(t, indexer.Process(ctx, marker))
	refresh()
	p = check("12", "pending")
	if !p.Pending[0].DeclaredThrough.Equal(end) || p.Pending[0].ConfirmedThrough != nil {
		t.Fatal("来源先行声明被解释为已可检索", p)
	}
	riskQuery := analytics.RiskQuery{CoverageQuery: analytics.CoverageQuery{Window: w}}
	var pendingRisk analytics.RiskPage
	client.request("POST", "/overview/incident-risk", "", riskQuery, &pendingRisk, 200)
	if progress := pendingRisk.AlertProgress; progress == nil || progress.State != "pending" || len(progress.Pending) != 1 || progress.Pending[0].ID != "period_src" || !progress.Pending[0].DeclaredThrough.Equal(end) {
		t.Fatal("风险队列未指出仍待索引的来源", progress)
	}
	filtered := riskQuery
	filtered.NetworkDomain = "office"
	var scopedRisk analytics.RiskPage
	client.request("POST", "/overview/incident-risk", "", filtered, &scopedRisk, 200)
	if scopedRisk.AlertProgress != nil {
		t.Fatal("按网络域筛选的风险列表包含租户来源")
	}
	var job assistant.Job
	client.request("POST", "/analysis/jobs", "period_partial", assistant.Request{Kind: "topic", Title: "来源进度", Timezone: "UTC", Window: w}, &job, 202)
	if len(job.Evidence.Segments) != 1 || len(job.Evidence.Segments[0].AlertProgress.Pending) != 0 {
		t.Fatal("通用报告正文包含来源身份")
	}
	publish := func(id string) {
		t.Helper()
		for i, action := range []string{"submit", "approve", "publish"} {
			client.request("POST", "/analysis/jobs/"+id+"/publication", "", store.ReportPublicationChange{Action: action, ExpectedRevision: int64(i)}, nil, 200)
		}
	}
	for _, scope := range []string{tenant, otherTenant} {
		if _, err := f.Runtime.ClaimReportRevision(ctx, scope); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("未发布的报告进入了补算队列", err)
		}
	}
	publish(job.ID)
	tail := receive(alert("late"))
	check("12", "pending")
	_, err = api.SweepReportRevisions(ctx, "")
	require(t, err)
	var waiting bool
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT next_alert_check_at>now() AND NOT EXISTS(
	 SELECT 1 FROM analysis_jobs WHERE tenant_id=$1 AND source_report_id=$2) FROM report_publications WHERE tenant_id=$1 AND report_id=$2`, tenant, job.ID).Scan(&waiting))
	if !waiting {
		t.Fatal("迟到的告警尚不可检索时应继续等待")
	}
	require(t, indexer.Process(ctx, tail))
	refresh()
	check("13", "complete")
	var confirmedRisk analytics.RiskPage
	client.request("POST", "/overview/incident-risk", "", riskQuery, &confirmedRisk, 200)
	if !confirmedRisk.AlertProgress.Complete() || confirmedRisk.Snapshot == pendingRisk.Snapshot || confirmedRisk.High != pendingRisk.High || confirmedRisk.Uncertain != pendingRisk.Uncertain {
		t.Fatal("同一统计时点的风险来源送齐后未更新计数口径", confirmedRisk)
	}
	riskQuery.Snapshot = pendingRisk.Snapshot
	client.request("POST", "/overview/incident-risk", "", riskQuery, nil, 409)
	filtered.Snapshot = scopedRisk.Snapshot
	client.request("POST", "/overview/incident-risk", "", filtered, &scopedRisk, 200)
	// 模拟重启后的下一个到期时刻。两个平台实例同时领取，原报告只应产生一份独立草稿。
	exec(`UPDATE report_publications SET next_alert_check_at=now() WHERE tenant_id=$1 AND report_id=$2`, tenant, job.ID)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			instance := &platform.API{DB: f.Runtime, ES: es}
			_, err := instance.SweepReportRevisions(ctx, "")
			results <- err
		}()
	}
	for range 2 {
		require(t, <-results)
	}
	var revisionID string
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT id FROM analysis_jobs WHERE tenant_id=$1 AND source_report_id=$2
	 AND provider_id IS NULL AND river_job_id IS NULL AND prompt='' AND answer IS NULL`, tenant, job.ID).Scan(&revisionID))
	revised, err := f.Runtime.ReportForDownload(ctx, u, revisionID)
	require(t, err)
	if revised.Revision != job.Revision+1 || revised.SourceReportRevision != job.Revision || revised.SourceReportID != job.ID ||
		!reflect.DeepEqual(revised.Request, job.Request) || revised.Result.Code != "statistics_only" || !revised.Evidence.AlertsComplete() {
		t.Fatal("补算未沿用原统计期或未生成独立统计修订")
	}
	revisedHTML, err := assistant.ReportHTML(revised)
	require(t, err)
	if revised.ReportRisk == nil || !revised.ReportRisk.CountsComplete() || !strings.Contains(string(revisedHTML), "完整总数 · 高风险") || !strings.Contains(string(revisedHTML), "完整总数</td><td>13") || !strings.Contains(string(revisedHTML), job.ID) ||
		!strings.Contains(string(revisedHTML), "本次补算自修订 1") {
		t.Fatal("补算报告缺少完整数或原报告出处")
	}
	var audits, drafts int
	require(t, f.Owner.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='reports.statistics_revision' AND object_id=$2),
	 (SELECT count(*) FROM analysis_jobs WHERE tenant_id=$1 AND source_report_id=$3)`, tenant, revisionID, job.ID).Scan(&audits, &drafts))
	if audits != 1 || drafts != 1 {
		t.Fatal("补算回执或独立修订数错误", audits, drafts)
	}
	if _, err := f.Runtime.ClaimReportRevision(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("已补算的原报告再次到期", err)
	}
	part, err := f.Runtime.ReportForDownload(ctx, u, job.ID)
	require(t, err)
	html, err := assistant.ReportHTML(part)
	require(t, err)
	if part.ReportRisk == nil || part.ReportRisk.CountsComplete() || !strings.Contains(string(html), "已观测 · 高风险") || !strings.Contains(string(html), "办公区设备") || !strings.Contains(string(html), "已观测告警数</td><td>12") {
		t.Fatal("重新下载部分报告丢失生成时的来源与计数")
	}
	auditor, auditorPassword := governanceMember(t, ctx, f.Owner, u, "audit_"+tenant)
	require(t, f.Runtime.AssignGovernanceRole(ctx, u, governance.Assignment{UserID: auditor.ID, RoleID: governance.Auditor, ExpectedRevision: auditor.Revision}))
	auditClient := authenticatedFaultHTTP(t, ctx, f.Runtime, api, auditor.Username, auditorPassword)
	auditClient.request("POST", "/overview", "", w, nil, 403)
	reader, _, err := f.Runtime.Password(ctx, auditor.Username)
	require(t, err)
	ordinary, err := f.Runtime.ReportForDownload(ctx, reader, job.ID)
	require(t, err)
	html, err = assistant.ReportHTML(ordinary)
	require(t, err)
	if strings.Contains(string(html), "办公区设备") || strings.Contains(string(html), "period_src") || !strings.Contains(string(html), "已观测告警数</td><td>12") {
		t.Fatal("已发布报告的普通正文未按当前授权展示汇总")
	}
	if _, err := f.Runtime.ReportForDownload(ctx, reader, revisionID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("报告读者提前看到了补算草稿", err)
	}
	publish(revisionID)
	published, err := f.Runtime.ReportForDownload(ctx, reader, revisionID)
	require(t, err)
	if published.ID != revisionID || !published.Evidence.AlertsComplete() {
		t.Fatal("发布后未能下载已补齐的报告")
	}
	if _, err := f.Runtime.ClaimReportRevision(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("完整的修订发布后再次加入补算队列", err)
	}
	if _, err := f.Runtime.ReportForDownload(ctx, foreign, revisionID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("补算报告跨租户可见", err)
	}
	var full assistant.Job
	client.request("POST", "/analysis/jobs", "period_full", assistant.Request{Kind: "topic", Title: "完整周期", Timezone: "UTC", Window: w}, &full, 202)
	final, err := f.Runtime.ReportForDownload(ctx, u, full.ID)
	require(t, err)
	html, err = assistant.ReportHTML(final)
	require(t, err)
	if !strings.Contains(string(html), "告警完整总数</td><td>13") || strings.Contains(string(html), "未送齐的告警来源") {
		t.Fatal("完整报告或其来源说明错误")
	}
	other, err := api.Overview(ctx, foreign, w)
	require(t, err)
	if other.AlertProgress.Expected != 0 || len(other.AlertProgress.Pending) != 0 {
		t.Fatal("读到其他租户的来源")
	}
	require(t, indexer.Process(ctx, receive(alert("outside-manifest"))))
	refresh()
	p = check("14", "pending")
	if len(p.Pending) != 1 || p.Pending[0].ID != "period_src" {
		t.Fatal("未定位迟到的清单外设备告警", p)
	}
	require(t, indexer.Process(ctx, receive(seal([]string{}))))
	refresh()
	check("14", "pending")

	// 下一时段先到一条告警，随后两个来源都声明零条。旧时段的矛盾清单也不能充当最后确认。
	w = analytics.Window{Start: end, End: end.Add(time.Hour)}
	require(t, indexer.Process(ctx, receive(alert("before-empty-manifest"))))
	require(t, indexer.Process(ctx, receive(seal([]string{}), quietSeal())))
	refresh()
	p = check("1", "pending")
	if p.Confirmed != 1 || len(p.Pending) != 1 || p.Pending[0].ID != "period_src" || p.Pending[0].ConfirmedThrough != nil {
		t.Fatal("空清单与索引不符，或展示了已失效的上期确认", p)
	}
}
