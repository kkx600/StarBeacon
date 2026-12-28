//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/admin"
	"github.com/kkx600/StarBeacon/internal/agent"
	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
)

// consolePipe 在内存中连接平台与采集器两端，替代 gRPC 流。
type consolePipe struct {
	ctx  context.Context
	send chan<- []byte
	recv <-chan []byte
}

func (p consolePipe) Send(m *sensorv1.ConsoleData) error {
	select {
	case p.send <- append([]byte(nil), m.Data...):
		return nil
	case <-p.ctx.Done():
		return io.EOF
	}
}
func (p consolePipe) Recv() (*sensorv1.ConsoleData, error) {
	select {
	case data := <-p.recv:
		return &sensorv1.ConsoleData{Data: data}, nil
	case <-p.ctx.Done():
		return nil, io.EOF
	}
}

func TestSensorConsoleManagesCollectorThroughTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := newIsolatedDatabase(t, ctx)
	tenant, other, password := store.RandomID("it_console_"), store.RandomID("it_console_b_"), store.Token()
	for _, name := range []string{tenant, other} {
		require(t, admin.Bootstrap(ctx, f.Owner, name, "远程管理验收", name, password, "admin"))
	}
	identity := transport.SensorIdentity{TenantID: tenant, SensorID: "sensor_owned", RegistrationID: "registration_1"}
	_, err := f.Owner.Pool.Exec(ctx, `INSERT INTO sensors(tenant_id,id,name,registration_id,active,last_seen) VALUES($1,$2,'机房探针',$3,true,now())`, tenant, identity.SensorID, identity.RegistrationID)
	require(t, err)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	hub := console.NewHub()
	client := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Signer: private, Consoles: hub}, tenant, password)
	foreign := authenticatedFaultHTTP(t, ctx, f.Runtime, &platform.API{DB: f.Runtime, Signer: private, Consoles: hub}, other, password)
	base := "/sensors/sensor_owned/console/"
	client.request("GET", base+"auth/me", "", nil, nil, 503)

	path := filepath.Join(t.TempDir(), "agent.db")
	wal, err := agent.OpenWAL(path, tenant, identity.SensorID, identity.RegistrationID, 4<<20)
	require(t, err)
	defer wal.Close()
	up, down := make(chan []byte), make(chan []byte)
	link, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		_ = console.Serve(link, consolePipe{link, up, down}, agent.ConsoleHandler(wal, public, path, nil))
	}()
	go func() { _ = hub.Serve(link, identity, consolePipe{link, down, up}) }()
	for hub.Tunnel(tenant, identity.SensorID) == nil && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}

	var opened struct {
		Username string `json:"username"`
		CSRF     string `json:"csrf_token"`
		Sensor   struct{ Name string }
	}
	client.request("GET", base+"auth/me", "", nil, &opened, 200)
	if opened.Username != tenant || opened.CSRF == "" || opened.Sensor.Name != "机房探针" {
		t.Fatal("没有沿用平台登录身份", opened)
	}
	var health struct {
		SensorID string `json:"sensor_id"`
	}
	client.request("GET", base+"identity", "", nil, &health, 200)
	client.request("PUT", base+"capture-config", "", map[string]any{}, nil, 400)
	client.request("POST", base+"auth/login", "", map[string]any{}, nil, 404)
	client.request("GET", base+"unknown", "", nil, nil, 404)
	foreign.request("GET", base+"identity", "", nil, nil, 404)

	var page struct {
		Items []struct {
			ID      string
			Console bool
		}
	}
	client.request("GET", "/sensors", "", nil, &page, 200)
	if len(page.Items) != 1 || !page.Items[0].Console {
		t.Fatal("探针列表没有标明可以远程管理", page)
	}
	response, err := client.client.Get(client.origin + "/api/v1" + base + "identity")
	require(t, err)
	_ = response.Body.Close()
	if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" {
		t.Fatal("采集器响应没有按数据处理", response.Header)
	}
	require(t, f.Runtime.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var openings, changes int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='sensor.console.open'), count(*) FILTER (WHERE action='sensor.console.change' AND object_id='sensor_owned/PUT capture-config') FROM operation_audits`).Scan(&openings, &changes); err != nil {
			return err
		}
		if openings != 1 || changes != 1 {
			t.Error("平台没有记录远程管理操作", openings, changes)
		}
		return nil
	}))

	// 停用或重新注册后，原通道不能继续使用。
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE sensors SET registration_id='registration_2' WHERE tenant_id=$1`, tenant)
	require(t, err)
	client.request("GET", base+"identity", "", nil, nil, http.StatusServiceUnavailable)
	_, err = f.Owner.Pool.Exec(ctx, `UPDATE sensors SET registration_id='registration_1',active=false WHERE tenant_id=$1`, tenant)
	require(t, err)
	client.request("GET", base+"identity", "", nil, nil, http.StatusConflict)
}
