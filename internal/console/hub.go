package console

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/transport"
)

func plainHTTP2() *http.Protocols {
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	return &protocols
}

func liveness() *http.HTTP2Config {
	return &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second}
}

// Tunnel 是一台采集器当前的管理通道。
type Tunnel struct {
	RegistrationID string
	Since          time.Time
	client         *http.ClientConn
	conn           *Conn
}

func (t *Tunnel) RoundTrip(r *http.Request) (*http.Response, error) { return t.client.RoundTrip(r) }

// Link 是采集器控制连接的加密状态，取自实际握手结果。
type Link struct {
	RegistrationID     string    `json:"registration_id"`
	TLSVersion         string    `json:"tls_version"`
	CipherSuite        string    `json:"cipher_suite"`
	CertificateSHA256  string    `json:"certificate_sha256"`
	CertificateExpires time.Time `json:"certificate_expires_at"`
	RemoteAddress      string    `json:"remote_address"`
	ConnectedAt        time.Time `json:"connected_at"`
}

type sensorKey struct{ tenant, sensor string }

// Hub 保存在线采集器的连接状态和管理通道，每台采集器只保留最近建立的一条。
type Hub struct {
	mu      sync.Mutex
	tunnels map[sensorKey]*Tunnel
	links   map[sensorKey]*Link
}

func NewHub() *Hub { return &Hub{tunnels: map[sensorKey]*Tunnel{}, links: map[sensorKey]*Link{}} }

// Connect 登记一条控制连接，返回的函数在连接结束时调用。
func (h *Hub) Connect(identity transport.SensorIdentity, state tls.ConnectionState, remote string) func() {
	if h == nil || len(state.PeerCertificates) == 0 {
		return func() {}
	}
	leaf, key := state.PeerCertificates[0], sensorKey{identity.TenantID, identity.SensorID}
	digest := sha256.Sum256(leaf.Raw)
	link := &Link{RegistrationID: identity.RegistrationID, TLSVersion: tls.VersionName(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		CertificateSHA256: hex.EncodeToString(digest[:]), CertificateExpires: leaf.NotAfter.UTC(), RemoteAddress: remote, ConnectedAt: time.Now().UTC()}
	h.mu.Lock()
	h.links[key] = link
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.links[key] == link {
			delete(h.links, key)
		}
	}
}

// Link 返回采集器当前控制连接的加密状态，未连接时返回 nil。
func (h *Hub) Link(tenant, sensor string) *Link {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.links[sensorKey{tenant, sensor}]
}

// Serve 登记通道并保持到流结束。identity 须已由证书核验。
func (h *Hub) Serve(ctx context.Context, identity transport.SensorIdentity, stream Stream) error {
	conn := NewConn(stream)
	defer conn.Close()
	dial := http.Transport{
		DialContext:        func(context.Context, string, string) (net.Conn, error) { return conn, nil },
		Protocols:          plainHTTP2(),
		HTTP2:              liveness(),
		DisableCompression: true,
	}
	client, err := dial.NewClientConn(ctx, "http", "collector:80")
	if err != nil {
		return err
	}
	defer client.Close()
	key := sensorKey{identity.TenantID, identity.SensorID}
	tunnel := &Tunnel{RegistrationID: identity.RegistrationID, Since: time.Now().UTC(), client: client, conn: conn}
	h.mu.Lock()
	previous := h.tunnels[key]
	h.tunnels[key] = tunnel
	h.mu.Unlock()
	if previous != nil {
		_ = previous.conn.Close()
	}
	defer func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.tunnels[key] == tunnel {
			delete(h.tunnels, key)
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-conn.Done():
		return nil
	}
}

// Tunnel 返回采集器当前的通道，未连接时返回 nil。
func (h *Hub) Tunnel(tenant, sensor string) *Tunnel {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tunnels[sensorKey{tenant, sensor}]
}

// Serve 在采集器一侧处理平台请求，直到流结束。
func Serve(ctx context.Context, stream Stream, handler http.Handler) error {
	conn := NewConn(stream)
	defer conn.Close()
	server := &http.Server{Handler: handler, Protocols: plainHTTP2(), HTTP2: liveness(), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 32 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	defer server.Close()
	err := server.Serve(&single{conn: conn})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cause := conn.Err(); cause != nil {
		return cause
	}
	return err
}

// single 只交出一条连接，随后等待它结束。
type single struct {
	conn  *Conn
	given bool
}

func (l *single) Accept() (net.Conn, error) {
	if !l.given {
		l.given = true
		return l.conn, nil
	}
	<-l.conn.Done()
	return nil, net.ErrClosed
}
func (l *single) Close() error { return l.conn.Close() }
func (*single) Addr() net.Addr { return address{} }
