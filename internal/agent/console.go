package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/clientip"
	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const consoleCookie = "starbeacon_console"

// consoleSessions 为每个已授权的平台请求保存一次性身份，本机接口沿用原有的权限检查。
type consoleSessions struct{ active sync.Map }

func (s *consoleSessions) Session(_ context.Context, token string) (model.Principal, error) {
	if u, ok := s.active.Load(token); ok {
		return u.(model.Principal), nil
	}
	return model.Principal{}, model.ErrUnauthenticated
}
func (*consoleSessions) Password(context.Context, string) (model.Principal, string, error) {
	return model.Principal{}, "", model.ErrUnauthenticated
}
func (*consoleSessions) CreateSession(context.Context, model.Principal) (string, string, error) {
	return "", "", errors.New("平台管理不使用本机会话")
}
func (*consoleSessions) DeleteSession(context.Context, string) error             { return nil }
func (*consoleSessions) LoginAudit(context.Context, model.Principal, bool) error { return nil }

// platformPrincipal 是平台经管理通道操作时的本机身份。
const platformPrincipal = "platform_admin"

// ConsoleHandler 处理经隧道到达的平台请求。每个请求都要带有平台对本机注册身份的签名授权。
func ConsoleHandler(wal *WAL, key ed25519.PublicKey, statePath string, tasks *TaskManager) http.Handler {
	sessions := &consoleSessions{}
	local := LocalHandler(wal, httpapi.NewAuth(sessions, nil, "", consoleCookie, true), statePath, tasks)
	identity := transport.SensorIdentity{TenantID: wal.TenantID, SensorID: wal.SensorID, RegistrationID: wal.RegistrationID}
	return httpapi.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grant, err := console.ReadGrant(r.Header.Get(console.GrantHeader), key, identity, time.Now())
		if err != nil {
			httpapi.Fail(w, r, 403, "console_grant_invalid", err.Error())
			return
		}
		opening := r.Method == http.MethodGet && r.URL.Path == "/api/local/v1/auth/me"
		if !strings.HasPrefix(r.URL.Path, "/api/local/v1/") || strings.HasPrefix(r.URL.Path, "/api/local/v1/auth/") && !opening {
			httpapi.Fail(w, r, 404, "not_found", "接口不存在")
			return
		}
		u := model.Principal{ID: platformPrincipal, TenantID: wal.TenantID, Username: consoleUsername(grant.Username), Role: "admin", CSRF: store.Token()}
		meta := model.RequestMetadata{SourceIP: grant.SourceIP, UserAgent: model.RequestMetadataFrom(r.Context()).UserAgent, RequestID: grant.RequestID}
		if opening {
			err := wal.DB.Update(func(tx *bolt.Tx) error {
				success, now := true, time.Now().UTC()
				return appendAudit(tx, LocalAudit{Username: u.Username, Success: &success, Action: "console.open", RequestID: meta.RequestID, SourceIP: meta.SourceIP, UserAgent: meta.UserAgent, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, 180)})
			})
			if err != nil {
				httpapi.Fail(w, r, 503, "audit_unavailable", "采集器无法保存审计记录")
				return
			}
		}
		token := store.Token()
		sessions.active.Store(token, u)
		defer sessions.active.Delete(token)
		r = r.WithContext(model.WithRequestMetadata(r.Context(), meta))
		for _, name := range []string{console.GrantHeader, "Cookie", "Origin", "Sec-Fetch-Site", "Authorization"} {
			r.Header.Del(name)
		}
		r.AddCookie(&http.Cookie{Name: consoleCookie, Value: token})
		r.Header.Set("X-CSRF-Token", u.CSRF)
		r.RemoteAddr = net.JoinHostPort(grant.SourceIP, "0")
		local.ServeHTTP(w, r)
	}), clientip.Policy{})
}

// consoleUsername 在本机审计中标明操作来自平台，长度不超过审计字段上限。
func consoleUsername(name string) string {
	name = "平台：" + name
	for len(name) > 64 || !utf8.ValidString(name) {
		name = name[:len(name)-1]
	}
	return name
}

// serveConsole 保持到平台的管理通道，断开后重连。平台版本较旧时每隔一段时间再尝试。
func serveConsole(ctx context.Context, client sensorv1.SensorServiceClient, handler http.Handler) error {
	for ctx.Err() == nil {
		run, cancel := context.WithCancel(ctx)
		started := time.Now()
		stream, err := client.ServeConsole(run)
		if err == nil {
			err = console.Serve(run, stream, handler)
		}
		cancel()
		wait := 5 * time.Second
		switch {
		case status.Code(err) == codes.Unimplemented:
			wait = 10 * time.Minute
		case time.Since(started) > time.Minute:
			wait = time.Second
		default:
			slog.Debug("管理通道等待重连", "error", err)
		}
		if !pause(ctx, wait) {
			return nil
		}
	}
	return nil
}
