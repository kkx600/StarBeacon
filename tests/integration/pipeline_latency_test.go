//go:build integration

package integration

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

func TestProcessingLatencyUsesSearchProofAndTenantScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := newIsolatedDatabase(t, ctx)
	tenant, other := store.RandomID("it_pipeline_"), store.RandomID("it_pipeline_")
	password := store.Token()
	for _, id := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, db.Owner, id, "处理性能夹具", id, password, "admin"))
	}
	require(t, admin.Bootstrap(ctx, db.Owner, tenant, "处理性能夹具", tenant+"_viewer", password, "viewer"))
	staging := t.TempDir()
	objects, err := packetarchive.NewLocalObjects(filepath.Join(staging, "objects"))
	require(t, err)
	api := func(username string) *liveHTTP {
		return authenticatedFaultHTTP(t, ctx, db.Runtime, &platform.API{DB: db.Runtime, Packets: objects, PacketStaging: staging}, username, password)
	}
	owner, foreign, viewer := api(tenant), api(other), api(tenant+"_viewer")
	now := time.Now().UTC()
	day := now.Format("2006-01-02")
	index, err := contract.EventIndexName("alerts", 180, contract.IndexLayout{}.For("alerts").Period, day)
	require(t, err)
	alert := model.Alert{TenantID: tenant, EventID: "pipeline_first", SensorID: "fixture_probe", RegistrationID: "fixture_registration", Timestamp: now, ObservedAt: now, ReceivedAt: now}
	alert.Source = model.Endpoint{IP: "192.0.2.10", Port: 40000}
	alert.Destination = model.Endpoint{IP: "198.51.100.20", Port: 80}
	alert.Network.Transport = "tcp"
	alert.Event.Original = "{}"
	picked, err := db.Runtime.SampleAlertPipeline(ctx, index, "pipeline_batch_1", alert)
	require(t, err)
	if !picked {
		t.Fatal("首个告警样本未登记")
	}
	second := alert
	second.EventID = "pipeline_second"
	picked, err = db.Runtime.SampleAlertPipeline(ctx, index, "pipeline_batch_2", second)
	require(t, err)
	if picked {
		t.Fatal("同租户同分钟超出采样预算")
	}
	probe := store.PipelineProbe{TenantID: tenant, Index: index, EventID: alert.EventID}
	require(t, db.Runtime.ObservePipelineWrite(ctx, probe, false, false))
	require(t, db.Runtime.ObservePipelineWrite(ctx, probe, true, false))
	observed, err := db.Runtime.ClaimPipelineProbe(ctx, tenant)
	require(t, err)
	if observed != probe {
		t.Fatal("搜索复核没有使用冻结的事件身份和索引", observed)
	}
	window := store.PipelineQuery{Start: now.Add(-time.Hour), End: now.Add(time.Minute / 2)}
	const path = "/pipeline-latency"
	var report store.PipelineReport
	owner.request("POST", path, "", window, &report, 200)
	if len(report.Stages) != 7 || len(report.Recent) != 1 || report.Stages[0].Eligible != 1 || report.Stages[0].Pending != 1 ||
		report.Stages[0].P50 != nil || report.Stages[0].OldestFailure == nil || report.Stages[1].Completed != 0 {
		t.Fatalf("ES 写入或首次失败记录被误判为可检索：%+v", report.Stages)
	}
	require(t, db.Runtime.ConfirmPipelineSearch(ctx, observed))
	owner.request("POST", path, "", window, &report, 200)
	if report.Stages[0].Completed != 1 || report.Stages[0].P95 == nil || report.Stages[0].OldestFailure == nil ||
		report.Stages[1].Completed != 1 || report.Stages[3].Mode != "replay" || report.Stages[3].Eligible != 0 {
		t.Fatalf("可检索回执、首次失败或回放分组不一致：%+v", report.Stages)
	}
	probeID := transport.SensorIdentity{TenantID: tenant, SensorID: alert.SensorID, RegistrationID: alert.RegistrationID}
	_, err = db.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id) VALUES($1,$2,'链路样本探针',$3)`,
		tenant, probeID.SensorID, probeID.RegistrationID)
	require(t, err)
	archiveStart := now.Add(-100 * time.Millisecond)
	manifest, _, stored := packetMaterial(t, probeID, "trace_archive", archiveStart)
	version, err := objects.Put(ctx, packetarchive.ObjectKey(manifest), bytes.NewReader(stored), int64(len(stored)), packetarchive.Digest(stored))
	require(t, err)
	archive, _, err := db.Runtime.BeginPacketArchive(ctx, probeID, manifest)
	require(t, err)
	require(t, db.Runtime.RegisterPacketObject(ctx, probeID, archive, version))
	_, err = db.Runtime.CompletePacketArchive(ctx, probeID, archive)
	require(t, err)
	var trace store.PipelineTrace
	tracePath := path + "/" + alert.EventID
	owner.request("GET", tracePath, "", nil, &trace, 200)
	if !trace.CanAnnotate || trace.Evidence != nil || trace.SearchableAt == nil {
		t.Fatalf("追踪记录没有保留真实可检索时间或标注入口：%+v", trace)
	}
	mark := packetanalysis.LatencyAnnotation{ArchiveID: manifest.Capture.ID, FirstFrame: 1, ReadyFrame: 4, Scope: "session"}
	viewer.request("POST", tracePath, "", mark, nil, 403)
	foreign.request("GET", tracePath, "", nil, nil, 404)
	foreign.request("POST", tracePath, "", mark, nil, 404)
	owner.request("POST", tracePath, "", mark, &trace, 200)
	if trace.Evidence == nil || trace.CanAnnotate || trace.Evidence.Ready.CapturedAt.Sub(trace.Evidence.First.CapturedAt) != 3*time.Millisecond {
		t.Fatalf("未从冻结的原包读取首包和证据帧：%+v", trace)
	}
	owner.request("POST", tracePath, "", mark, &trace, 200)
	mark.ReadyFrame++
	owner.request("POST", tracePath, "", mark, nil, 409)
	owner.request("POST", path, "", window, &report, 200)
	if report.Stages[4].Completed != 1 || report.Stages[5].Eligible != 0 || report.Stages[6].P95 == nil ||
		*report.Stages[6].P95 < .09 || *report.Stages[6].P95 > .11 {
		t.Fatalf("阶段未按首包范围和探针观察时钟分组：%+v", report.Stages)
	}
	foreign.request("POST", path, "", window, &report, 200)
	if report.Stages[0].Eligible != 0 || report.Stages[0].P99 != nil {
		t.Fatal("报告混入了其他租户的告警样本")
	}
	viewer.request("POST", path, "", window, nil, 403)
	window.End = window.Start
	owner.request("POST", path, "", window, nil, 400)
}
