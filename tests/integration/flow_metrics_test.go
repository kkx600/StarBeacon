//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"github.com/kkx600/StarBeacon/internal/ingest"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"github.com/kkx600/StarBeacon/internal/worker"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func TestApplicationFlowMeteringPrimarySwitchRevisionAndTenantIsolation(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 75*time.Second)
	defer stop()
	fixture := newIsolatedDatabase(t, ctx)
	password := store.Token()
	tenant, foreign := store.RandomID("meter_test_"), store.RandomID("meter_foreign_")
	require(t, admin.Bootstrap(ctx, fixture.Owner, tenant, "计量夹具", tenant, password, "admin"))
	require(t, admin.Bootstrap(ctx, fixture.Owner, tenant, "计量夹具", tenant+"_viewer", password, "viewer"))
	require(t, admin.Bootstrap(ctx, fixture.Owner, foreign, "隔离夹具", foreign, password, "admin"))
	queue, err := bus.OpenNamespace(ctx, os.Getenv("SB_NATS_URL"), store.RandomID("meter_"))
	require(t, err)
	t.Cleanup(queue.Close)
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		for _, name := range bus.StreamNames() {
			require(t, queue.JS.DeleteStream(clean, queue.StreamName(name)))
		}
	})
	require(t, queue.Ensure(ctx, 1, 16<<20))
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	api := &platform.API{DB: fixture.Runtime, ES: es}
	operator := authenticatedFaultHTTP(t, ctx, fixture.Runtime, api, tenant, password)
	viewer := authenticatedFaultHTTP(t, ctx, fixture.Runtime, &platform.API{DB: fixture.Runtime, ES: es}, tenant+"_viewer", password)
	other := authenticatedFaultHTTP(t, ctx, fixture.Runtime, &platform.API{DB: fixture.Runtime, ES: es}, foreign, password)

	dir := t.TempDir()
	ca := filepath.Join(dir, "pki")
	require(t, admin.DevPKI(ca, nil))
	firstDir, mirrorDir := filepath.Join(dir, "primary"), filepath.Join(dir, "mirror")
	first, err := admin.Provision(ctx, fixture.Owner, tenant, "sensor_primary", "主探针", ca, firstDir)
	require(t, err)
	mirror, err := admin.Provision(ctx, fixture.Owner, tenant, "sensor_mirror", "镜像探针", ca, mirrorDir)
	require(t, err)
	tls, err := transport.TLS(filepath.Join(ca, "ca.crt"), filepath.Join(ca, "server.crt"), filepath.Join(ca, "server.key"), true)
	require(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tls)))
	sensorv1.RegisterSensorServiceServer(server, &ingest.Server{DB: fixture.Runtime, Bus: queue})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	mainClient, mirrorClient := packetClient(t, listener.Addr().String(), ca, firstDir), packetClient(t, listener.Addr().String(), ca, mirrorDir)
	stream, err := queue.JS.Stream(ctx, queue.StreamName(bus.FlowMetrics))
	require(t, err)
	indexer := worker.Indexer{DB: fixture.Runtime, ES: es, Bus: queue}
	readQueued := func() []byte {
		t.Helper()
		msg, err := stream.GetLastMsgForSubject(ctx, queue.Subject(bus.FlowMetricsSubject))
		require(t, err)
		return msg.Data
	}
	upload := func(client sensorv1.SensorServiceClient, window flowmeter.Window, eligible bool) {
		t.Helper()
		body, err := json.Marshal(window)
		require(t, err)
		ack, err := client.UploadFlowMetrics(ctx, &sensorv1.FlowMetricWindow{WindowJson: body})
		require(t, err)
		if ack.GetEligible() != eligible || ack.GetRevision() != window.Revision {
			t.Fatalf("计量主点确认错误，得到 %+v", ack)
		}
	}

	domain := store.MeteringChange{Domain: "验收网域", Sensor: first.SensorID, Interface: "eth0"}
	const route = "/traffic/metering-domains"
	u, _, err := fixture.Runtime.Password(ctx, tenant)
	require(t, err)
	asset := "asset_meter_fixture"
	_, err = fixture.Runtime.SaveInventory(ctx, u, "assets", asset, 0, json.RawMessage(`{"name":"计量终端","network_domain":"验收网域","active":true,"criticality":"normal","interfaces":[{"name":"eth0","ips":["192.0.2.17"]}]}`), "asset_meter_fixture")
	require(t, err)
	viewer.request("POST", route, "", domain, nil, 403)
	other.request("POST", route, "", domain, nil, 404)
	var active store.MeteringDomain
	operator.request("POST", route, "", domain, &active, 200)
	var duplicate store.MeteringDomain
	operator.request("POST", route, "", domain, &duplicate, 200)
	if duplicate != active || active.Registration != first.RegistrationID || !active.EffectiveAt.Equal(active.EffectiveAt.Truncate(flowmeter.Interval)) {
		t.Fatal("主点配置未绑定注册和完整窗口", active, duplicate)
	}
	domain.Domain = "重叠网域"
	operator.request("POST", route, "", domain, nil, 409)
	start := active.EffectiveAt
	w := flowmeter.Window{Interface: "eth0", Epoch: "meter_fixture", Start: start, Sequence: start.Unix() / 5, Revision: 1,
		Rows: []flowmeter.Bucket{{A: netip.MustParseAddr("192.0.2.17"), B: netip.MustParseAddr("198.51.100.49"), Label: flowmeter.Label{Status: "unknown"},
			AToB: 120, BToA: 80, Packets: 2, Active: 1, New: 1}}}
	if _, err := mainClient.UploadFlowMetrics(ctx, &sensorv1.FlowMetricWindow{WindowJson: []byte("{}")}); status.Code(err) != codes.InvalidArgument {
		t.Fatal("无效窗口应该在持久接入前被拒绝", err)
	}
	upload(mirrorClient, w, false)
	upload(mainClient, w, true)
	initial := readQueued()
	require(t, indexer.ProcessFlowMetrics(ctx, initial))
	w.Revision++
	w.Rows[0].Label = flowmeter.Label{Product: "example", ProductName: "示例业务", Category: "service", Status: "candidate"}
	upload(mainClient, w, true)
	upload(mainClient, w, true)
	revised := readQueued()
	require(t, indexer.ProcessFlowMetrics(ctx, revised))
	require(t, indexer.ProcessFlowMetrics(ctx, initial))
	w.Revision++
	w.Rows[0].AToB++
	upload(mainClient, w, true)
	require(t, indexer.ProcessFlowMetrics(ctx, readQueued()))
	info, err := stream.Info(ctx)
	require(t, err)
	if info.State.Msgs != 3 {
		t.Fatalf("重传或镜像点进入持久计量流，得到 %d 个窗口", info.State.Msgs)
	}
	timer := time.NewTimer(max(0, time.Until(start.Add(100*time.Millisecond))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	change := store.MeteringChange{Domain: active.Domain, Sensor: mirror.SensorID, Interface: "eth0", Expected: active.Revision}
	var next store.MeteringDomain
	operator.request("POST", route, "", change, &next, 200)
	if !next.EffectiveAt.After(start) {
		t.Fatal("主点切换时间边界错误", next)
	}
	old, err := fixture.Runtime.MeteringAssignment(ctx, first, "eth0", start)
	require(t, err)
	if old.Revision != active.Revision {
		t.Fatal("切换改写了过去的主点绑定")
	}
	w = flowmeter.Window{Interface: "eth0", Epoch: "meter_fixture", Start: next.EffectiveAt, Sequence: next.EffectiveAt.Unix() / 5, Revision: 1, Rows: []flowmeter.Bucket{}}
	upload(mainClient, w, false)
	upload(mirrorClient, w, true)
	require(t, indexer.ProcessFlowMetrics(ctx, readQueued()))
	res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex("sb-v2-app-metrics-5s-*"), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	res.Body.Close()
	values := url.Values{"start": {start.Format(time.RFC3339)}, "end": {next.EffectiveAt.Add(flowmeter.Interval).Format(time.RFC3339)}, "network_domain": {active.Domain}}
	path := "/traffic/application-metrics?" + values.Encode()
	var page, empty store.FlowMetricsPage
	viewer.request("GET", path, "", nil, &page, 200)
	other.request("GET", path, "", nil, &empty, 200)
	if page.Windows != 2 || page.Bytes != 200 || page.Packets != 2 || page.New != 1 || page.Active != 0 || len(page.Series) != 2 ||
		len(page.Assets) != 1 || page.Assets[0].ID != asset || page.Assets[0].Bytes != 200 || page.Assets[0].Name != "计量终端" ||
		len(page.Products) != 1 || page.Products[0].ID != "example" || page.Products[0].Bytes != 200 ||
		len(page.Statuses) != 1 || page.Statuses[0].ID != "candidate" || page.Statuses[0].Bytes != 200 || empty.Windows != 0 || empty.Bytes != 0 {
		t.Fatalf("应保留精确 IP 总数和新归因，并隔离另一租户。得到 %+v 和 %+v", page, empty)
	}
	require(t, fixture.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var audits int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM operation_audits WHERE tenant_id=$1 AND action='metering_domains.save'`, tenant).Scan(&audits); err != nil {
			return err
		}
		if audits != 2 {
			t.Fatalf("主点配置与实际修订的审计次数不一致，得到 %d", audits)
		}
		return nil
	}))
}
