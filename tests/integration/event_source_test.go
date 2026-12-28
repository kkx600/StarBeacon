//go:build integration

package integration

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/ingest"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// 还原告警会话前，按记录的时间找到所在归档。其他租户、查看者和无关时段都不能取得归档编号。
func TestPacketArchivesAroundEventUseSensorTimeAndTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	password := store.Token()
	for _, v := range []struct{ tenant, user, role string }{{"around_a", "around_admin", "admin"}, {"around_b", "around_other", "admin"}, {"around_a", "around_viewer", "viewer"}} {
		require(t, admin.Bootstrap(ctx, f.Owner, v.tenant, "会话还原验收", v.user, password, v.role))
	}
	root := t.TempDir()
	pki, sensor, staging := filepath.Join(root, "pki"), filepath.Join(root, "sensor"), filepath.Join(root, "staging")
	require(t, admin.DevPKI(pki, nil))
	require(t, os.Mkdir(staging, 0700))
	id, err := admin.Provision(ctx, f.Owner, "around_a", "sensor_owned", "会话还原探针", pki, sensor)
	require(t, err)
	objects, err := packetarchive.NewLocalObjects(filepath.Join(root, "objects"))
	require(t, err)
	tls, err := transport.TLS(filepath.Join(pki, "ca.crt"), filepath.Join(pki, "server.crt"), filepath.Join(pki, "server.key"), true)
	require(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tls)))
	sensorv1.RegisterSensorServiceServer(server, &ingest.Server{DB: f.Runtime, ControlOnly: true, Packets: objects, PacketStaging: staging})
	go server.Serve(listener)
	defer server.Stop()
	client := packetClient(t, listener.Addr().String(), pki, sensor)
	at := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	for name, captured := range map[string]time.Time{"packet_near": at, "packet_early": at.Add(-40 * time.Minute)} {
		m, _, stored := packetMaterial(t, id, name, captured)
		manifest, _, err := m.JSON()
		require(t, err)
		_, err = sendPacket(t, ctx, client, manifest, stored, 0)
		require(t, err)
	}
	user := func(name string) model.Principal {
		u, _, err := f.Owner.Password(ctx, name)
		require(t, err)
		return u
	}
	owner := user("around_admin")
	around := func(u model.Principal, sensor string, from, to time.Time) []string {
		t.Helper()
		ids, err := f.Runtime.PacketArchivesAround(ctx, u, sensor, from, to)
		require(t, err)
		return ids
	}
	if ids := around(owner, id.SensorID, at.Add(-time.Minute), at.Add(time.Second)); !slices.Equal(ids, []string{"packet_near"}) {
		t.Fatal("没有找到事件所在的归档", ids)
	}
	if ids := around(owner, id.SensorID, at.Add(-time.Hour), at.Add(time.Second)); !slices.Equal(ids, []string{"packet_near", "packet_early"}) {
		t.Fatal("跨多个归档的会话没有按时间从近到远返回", ids)
	}
	if ids := around(owner, "sensor_missing", at.Add(-time.Hour), at); len(ids) != 0 {
		t.Fatal("返回了其他探针的归档", ids)
	}
	if ids := around(user("around_other"), id.SensorID, at.Add(-time.Hour), at.Add(time.Second)); len(ids) != 0 {
		t.Fatal("返回了其他租户的归档", ids)
	}
	if _, err := f.Runtime.PacketArchivesAround(ctx, user("around_viewer"), id.SensorID, at.Add(-time.Hour), at); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("查看者可以定位原包", err)
	}
	if version, count, err := f.Runtime.TLSKeyState(ctx, "around_a"); err != nil || count != 0 || version != "" {
		t.Fatal("没有导入密钥时不应有版本标识", version, count, err)
	}
}

// 打开会话须以列表给出的编号和摘要为准，内容变化或属于其他租户时拒绝。
func TestEventSourceRequiresListedIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	es, err := store.OpenES(os.Getenv("SB_ES_URL"), os.Getenv("SB_ES_API_KEY"))
	require(t, err)
	now := time.Now().UTC()
	tenant := store.RandomID("source_")
	t.Cleanup(func() { deleteTenantEvents(t, es, tenant) })
	index := sharedEventIndex(t, "alerts", now.Format("2006-01-02"))
	require(t, es.EnsureIndex(ctx, index, now.Format("2006-01-02")))
	raw := `{"event_type":"alert","payload":"R0VUIC8="}`
	doc := model.Alert{EventID: store.RandomID("event_source_"), TenantID: tenant, SensorID: "sensor_source", RegistrationID: "reg_source", SourceGenerationID: "gen_source", Timestamp: now, ObservedAt: now, ReceivedAt: now, Severity: "high", RawSHA256: packetarchive.Digest([]byte(raw))}
	doc.Event.Kind, doc.Event.Original = "alert", raw
	for _, err := range es.Bulk(ctx, index, []model.Alert{doc}) {
		require(t, err)
	}
	res, err := es.API.Indices.Refresh(es.API.Indices.Refresh.WithIndex(index), es.API.Indices.Refresh.WithContext(ctx))
	require(t, err)
	_ = res.Body.Close()
	got, err := es.ReadEventSource(ctx, tenant, "alerts", doc.EventID, doc.RawSHA256)
	if err != nil || got.Event.Original != raw {
		t.Fatal("没有读到原始记录", got.Event.Original, err)
	}
	if _, err := es.ReadEventSource(ctx, tenant, "alerts", doc.EventID, packetarchive.Digest([]byte("其他内容"))); !errors.Is(err, store.ErrAlertIdentity) {
		t.Fatal("摘要不一致时没有拒绝", err)
	}
	if _, err := es.ReadEventSource(ctx, "source_other", "alerts", doc.EventID, doc.RawSHA256); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("读到了其他租户的记录", err)
	}
	if _, err := es.ReadEventSource(ctx, tenant, "metrics", doc.EventID, doc.RawSHA256); !errors.Is(err, assessment.ErrInput) {
		t.Fatal("接受了未知的数据范围", err)
	}
}
