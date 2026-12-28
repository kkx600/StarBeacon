package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

var probe = transport.SensorIdentity{TenantID: "tenant_owned", SensorID: "sensor_owned", RegistrationID: "registration_1"}

type tunnelServer struct {
	sensorv1.UnimplementedSensorServiceServer
	hub *Hub
}

func (s *tunnelServer) ServeConsole(stream grpc.BidiStreamingServer[sensorv1.ConsoleData, sensorv1.ConsoleData]) error {
	return s.hub.Serve(stream.Context(), probe, stream)
}

func tunnel(t *testing.T, handler http.Handler) (*Hub, sensorv1.SensorServiceClient, context.CancelFunc) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	hub, server := NewHub(), grpc.NewServer()
	sensorv1.RegisterSensorServiceServer(server, &tunnelServer{hub: hub})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///probe", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := sensorv1.NewSensorServiceClient(conn)
	return hub, client, connect(t, hub, client, handler)
}

func connect(t *testing.T, hub *Hub, client sensorv1.SensorServiceClient, handler http.Handler) context.CancelFunc {
	t.Helper()
	previous := hub.Tunnel(probe.TenantID, probe.SensorID)
	ctx, cancel := context.WithCancel(t.Context())
	stream, err := client.ServeConsole(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = Serve(ctx, stream, handler) }()
	t.Cleanup(cancel)
	for deadline := time.Now().Add(5 * time.Second); hub.Tunnel(probe.TenantID, probe.SensorID) == previous; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("管理通道没有建立")
		}
	}
	return cancel
}

func get(t *testing.T, target http.RoundTripper, path string, body io.Reader) (*http.Response, error) {
	t.Helper()
	method := "GET"
	if body != nil {
		method = "POST"
	}
	request, err := http.NewRequestWithContext(t.Context(), method, "http://collector"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	return target.RoundTrip(request)
}

func TestTunnelCarriesConcurrentRequestsBothWays(t *testing.T) {
	large, release := bytes.Repeat([]byte("starbeacon"), 400_000), make(chan struct{})
	hub, client, stop := tunnel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/large":
			_, _ = w.Write(large)
		case "/slow":
			<-release
		default:
			_, _ = io.Copy(w, r.Body)
		}
	}))
	current := hub.Tunnel(probe.TenantID, probe.SensorID)
	if current.RegistrationID != probe.RegistrationID || hub.Tunnel("tenant_other", probe.SensorID) != nil {
		t.Fatal("管理通道没有按租户和探针区分")
	}
	slow := make(chan error, 1)
	go func() {
		response, err := get(t, current, "/slow", nil)
		if err == nil {
			err = response.Body.Close()
		}
		slow <- err
	}()
	response, err := get(t, current, "/large", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil || !bytes.Equal(body, large) {
		t.Fatal("较大的响应不完整", len(body), err)
	}
	response, err = get(t, current, "/echo", bytes.NewReader(large))
	if err != nil {
		t.Fatal(err)
	}
	if body, err = io.ReadAll(response.Body); err != nil || !bytes.Equal(body, large) {
		t.Fatal("上传内容不完整", len(body), err)
	}
	close(release)
	if err := <-slow; err != nil {
		t.Fatal("并行的慢请求失败", err)
	}
	// 重新建立后使用新的通道，旧通道随即结束。
	connect(t, hub, client, http.NotFoundHandler())
	if response, err = get(t, hub.Tunnel(probe.TenantID, probe.SensorID), "/echo", nil); err != nil || response.StatusCode != 404 {
		t.Fatal("没有切换到新的管理通道", err)
	}
	if _, err := get(t, current, "/echo", nil); err == nil {
		t.Fatal("旧通道仍可使用")
	}
	stop()
}

func TestTunnelIsRemovedWhenProbeLeaves(t *testing.T) {
	hub, _, stop := tunnel(t, http.NotFoundHandler())
	stop()
	for deadline := time.Now().Add(5 * time.Second); hub.Tunnel(probe.TenantID, probe.SensorID) != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("采集器断开后通道仍在登记")
		}
	}
	var missing *Hub
	if missing.Tunnel("a", "b") != nil || missing.Link("a", "b") != nil {
		t.Fatal("未启用时应视为没有连接")
	}
}

func TestServeReturnsReasonWhenPlatformRefuses(t *testing.T) {
	refused := errors.New("平台拒绝")
	err := Serve(t.Context(), brokenStream{refused}, http.NotFoundHandler())
	if !errors.Is(err, refused) {
		t.Fatal("没有返回流结束的原因", err)
	}
}

type brokenStream struct{ err error }

func (s brokenStream) Send(*sensorv1.ConsoleData) error     { return nil }
func (s brokenStream) Recv() (*sensorv1.ConsoleData, error) { return nil, s.err }

func TestGrantIsBoundToProbeAndTime(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	valid := Grant{TenantID: probe.TenantID, SensorID: probe.SensorID, RegistrationID: probe.RegistrationID, Username: "admin", SourceIP: "192.0.2.1", RequestID: "req_1", ExpiresAt: now.Add(GrantLifetime)}
	sign := func(change func(*Grant)) string {
		g := valid
		change(&g)
		token, err := g.Sign(private)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := sign(func(*Grant) {})
	if g, err := ReadGrant(token, public, probe, now); err != nil || g.Username != "admin" {
		t.Fatal("有效授权被拒绝", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, input := range map[string]struct {
		token string
		key   ed25519.PublicKey
		at    time.Time
	}{
		"空":       {"", public, now},
		"其他密钥":    {token, other, now},
		"内容改动":    {"e" + strings.Replace(token[1:], "a", "b", 1), public, now},
		"其他注册":    {sign(func(g *Grant) { g.RegistrationID = "registration_2" }), public, now},
		"其他租户":    {sign(func(g *Grant) { g.TenantID = "tenant_other" }), public, now},
		"过期":      {token, public, now.Add(GrantLifetime + clockSkew + time.Second)},
		"有效期过长":   {sign(func(g *Grant) { g.ExpiresAt = now.Add(time.Hour) }), public, now},
		"缺少操作人":   {sign(func(g *Grant) { g.Username = "" }), public, now},
		"来源地址不合法": {sign(func(g *Grant) { g.SourceIP = "bad" }), public, now},
	} {
		if _, err := ReadGrant(input.token, input.key, probe, input.at); !errors.Is(err, ErrGrant) {
			t.Error("没有拒绝无效授权", name)
		}
	}
	if _, err := valid.Sign(nil); err == nil {
		t.Fatal("没有签名密钥时不应生成授权")
	}
}
