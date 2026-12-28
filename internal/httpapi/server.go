// Package httpapi 统一请求身份、错误语义、会话和浏览器写操作保护。
package httpapi

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/buildinfo"
	"github.com/kkx600/StarBeacon/internal/clientip"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

type ctxKey int

const principalKey ctxKey = 0
const requestKey ctxKey = 1

type SessionStore interface {
	Password(context.Context, string) (model.Principal, string, error)
	CreateSession(context.Context, model.Principal) (string, string, error)
	Session(context.Context, string) (model.Principal, error)
	DeleteSession(context.Context, string) error
	LoginAudit(context.Context, model.Principal, bool) error
}
type Auth struct {
	Store              SessionStore
	Redis              *redis.Client
	Origin, CookieName string
	Secure             bool
	dummy              []byte
	mu                 sync.Mutex
	attempts           map[string]attempt
}
type attempt struct {
	Start time.Time
	Count int
}

// 不存在账号使用相同成本验证；随机占位哈希按进程生成一次，没有任何账号或会话资格。
var missingAccountHash = sync.OnceValue(func() string {
	hash, err := bcrypt.GenerateFromPassword([]byte(store.Token()), bcrypt.DefaultCost)
	if err != nil {
		panic("登录校验初始化失败")
	}
	return string(hash)
})

func NewAuth(s SessionStore, r *redis.Client, origin, cookie string, secure bool) *Auth {
	return &Auth{Store: s, Redis: r, Origin: origin, CookieName: cookie, Secure: secure, dummy: []byte(missingAccountHash()), attempts: map[string]attempt{}}
}
func Principal(r *http.Request) model.Principal {
	u, _ := r.Context().Value(principalKey).(model.Principal)
	return u
}
func RequestID(r *http.Request) string { id, _ := r.Context().Value(requestKey).(string); return id }
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func Fail(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	JSON(w, status, map[string]any{"code": code, "message": message, "request_id": RequestID(r)})
}

// InputReason 返回输入错误附带的字段说明。说明以“基础错误：说明”的形式包装，没有时返回通用提示。
func InputReason(err, base error, fallback string) string {
	if reason, found := strings.CutPrefix(err.Error(), base.Error()+"："); found {
		return reason
	}
	return fallback
}

func Decode(w http.ResponseWriter, r *http.Request, target any) error {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		return fmt.Errorf("请求必须使用 application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2*1024*1024)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e = d.Decode(target); e != nil {
		return fmt.Errorf("请求内容无效")
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return fmt.Errorf("请求包含额外内容")
	}
	return nil
}
func Middleware(next http.Handler, policy clientip.Policy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := store.RandomID("req_")
		w.Header().Set("X-Request-ID", id)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		peer := policy.Resolve(r)
		ua := strings.ToValidUTF8(r.UserAgent(), "�")
		if len(ua) > 512 {
			ua = ua[:512]
			for !utf8.ValidString(ua) {
				ua = ua[:len(ua)-1]
			}
		}
		meta := model.RequestMetadata{SourceIP: peer, UserAgent: ua, RequestID: id}
		r = r.WithContext(model.WithRequestMetadata(context.WithValue(r.Context(), requestKey, id), meta))
		defer func() {
			if v := recover(); v != nil {
				slog.Error("HTTP 请求异常", "request_id", id)
				Fail(w, r, 500, "internal_error", "服务异常，请稍后重试")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
func (a *Auth) origin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return (origin == "" || origin == a.Origin) && r.Header.Get("Sec-Fetch-Site") != "cross-site"
}
func (a *Auth) Require(admin bool, next http.HandlerFunc) http.HandlerFunc {
	return a.require(func(u model.Principal, r *http.Request) bool {
		return (!admin || u.Role == "admin") && allowedPlatformRoute(u, r)
	}, next)
}

func (a *Auth) RequireCapability(permission string, next http.HandlerFunc) http.HandlerFunc {
	return a.require(func(u model.Principal, _ *http.Request) bool { return u.HasAccess(permission) }, next)
}

func (a *Auth) require(allow func(model.Principal, *http.Request) bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, e := r.Cookie(a.CookieName)
		if e != nil || len(c.Value) != 64 {
			Fail(w, r, 401, "unauthenticated", "请先登录")
			return
		}
		u, e := a.Store.Session(r.Context(), c.Value)
		if e != nil {
			if !errors.Is(e, model.ErrUnauthenticated) {
				Fail(w, r, 503, "auth_unavailable", "认证服务异常，请稍后重试")
				return
			}
			Fail(w, r, 401, "session_expired", "会话已失效，请重新登录")
			return
		}
		if !allow(u, r) {
			Fail(w, r, 403, "forbidden", "当前账号无此操作权限")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if u.CSRF == "" || !a.origin(r) || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(u.CSRF)) != 1 {
				Fail(w, r, 403, "csrf_failed", "请求验证失败，请刷新页面后重试")
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), principalKey, u)))
	}
}

const rateScript = `local n=redis.call('INCR',KEYS[1]);if n==1 then redis.call('EXPIRE',KEYS[1],60) end;return n`

func (a *Auth) allowLogin(r *http.Request) (bool, error) {
	ip := model.RequestMetadataFrom(r.Context()).SourceIP
	if ip == "" {
		ip = (clientip.Policy{}).Resolve(r)
	}
	key := store.Hash(ip)
	if a.Redis != nil {
		n, e := a.Redis.Eval(r.Context(), rateScript, []string{"sb:login:" + key}).Int()
		return n <= 10, e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, v := range a.attempts {
		if now.Sub(v.Start) > time.Minute {
			delete(a.attempts, k)
		}
	}
	if len(a.attempts) > 1024 {
		return false, nil
	}
	v := a.attempts[key]
	if now.Sub(v.Start) > time.Minute {
		v = attempt{Start: now}
	}
	v.Count++
	a.attempts[key] = v
	return v.Count <= 10, nil
}
func (a *Auth) AllowLoginRequest(w http.ResponseWriter, r *http.Request) bool {
	if !a.origin(r) {
		Fail(w, r, 403, "origin_rejected", "请求来源不被允许")
		return false
	}
	ok, e := a.allowLogin(r)
	if e != nil {
		Fail(w, r, 503, "auth_unavailable", "认证服务异常，请稍后重试")
		return false
	}
	if !ok {
		w.Header().Set("Retry-After", "60")
		Fail(w, r, 429, "too_many_attempts", "登录尝试过多，请稍后重试")
		return false
	}
	return true
}

func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	if !a.AllowLoginRequest(w, r) {
		return
	}
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if e := Decode(w, r, &input); e != nil || len(input.Username) > 64 || len(input.Password) > 72 {
		Fail(w, r, 400, "invalid_request", "登录信息格式无效")
		return
	}
	phase := time.Now()
	u, hash, lookup := a.Store.Password(r.Context(), input.Username)
	telemetry.AuthPhaseDuration.WithLabelValues("credential_lookup").Observe(time.Since(phase).Seconds())
	compare := []byte(hash)
	if lookup != nil {
		compare = a.dummy
		u = model.Principal{Username: strings.TrimSpace(input.Username)}
	}
	phase = time.Now()
	e := bcrypt.CompareHashAndPassword(compare, []byte(input.Password))
	telemetry.AuthPhaseDuration.WithLabelValues("password_verify").Observe(time.Since(phase).Seconds())
	if lookup != nil && !errors.Is(lookup, model.ErrUnauthenticated) {
		Fail(w, r, 503, "auth_unavailable", "认证服务异常，请稍后重试")
		return
	}
	success := lookup == nil && e == nil
	phase = time.Now()
	e = a.Store.LoginAudit(r.Context(), u, success)
	telemetry.AuthPhaseDuration.WithLabelValues("audit_write").Observe(time.Since(phase).Seconds())
	if e != nil {
		Fail(w, r, 503, "audit_unavailable", "暂时无法记录登录，请稍后重试")
		return
	}
	if !success {
		Fail(w, r, 401, "invalid_credentials", "登录信息无效")
		return
	}
	phase = time.Now()
	token, csrf, e := a.Store.CreateSession(r.Context(), u)
	telemetry.AuthPhaseDuration.WithLabelValues("session_write").Observe(time.Since(phase).Seconds())
	if e != nil {
		if errors.Is(e, model.ErrUnauthenticated) {
			Fail(w, r, 401, "credentials_changed", "账号信息已变化，请重新登录")
			return
		}
		Fail(w, r, 503, "auth_unavailable", "认证服务异常，请稍后重试")
		return
	}
	u.CSRF = csrf
	a.WriteSessionCookie(w, token, 8*3600)
	JSON(w, 200, u)
}
func (a *Auth) WriteSessionCookie(w http.ResponseWriter, token string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: a.CookieName, Value: token, Path: "/", HttpOnly: true, Secure: a.Secure, SameSite: http.SameSiteStrictMode, MaxAge: seconds})
}
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(a.CookieName)
	if c == nil {
		Fail(w, r, 503, "auth_unavailable", "无法结束会话，请重试")
		return
	}
	var err error
	if auditor, ok := a.Store.(interface {
		CloseSession(context.Context, model.Principal, string) error
	}); ok {
		err = auditor.CloseSession(r.Context(), Principal(r), c.Value)
	} else {
		err = a.Store.DeleteSession(r.Context(), c.Value)
	}
	if err != nil {
		Fail(w, r, 503, "auth_unavailable", "无法结束会话，请重试")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.CookieName, Path: "/", HttpOnly: true, Secure: a.Secure, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	JSON(w, 200, map[string]bool{"ok": true})
}
func (a *Auth) Register(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("POST "+prefix+"/auth/login", a.Login)
	mux.HandleFunc("GET "+prefix+"/auth/me", a.Require(false, func(w http.ResponseWriter, r *http.Request) { JSON(w, 200, Principal(r)) }))
	mux.HandleFunc("POST "+prefix+"/auth/logout", a.Require(false, a.Logout))
}
func Health(mux *http.ServeMux, ready func(context.Context) error) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { JSON(w, 200, map[string]string{"status": "alive"}) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if ready(ctx) != nil {
			JSON(w, 503, map[string]string{"status": "unavailable"})
			return
		}
		// 升级程序据此确认新版本已经接管。该地址只在本机可见，代理不对外转发。
		JSON(w, 200, map[string]string{"status": "ready", "version": buildinfo.Version, "commit": buildinfo.Commit})
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(telemetry.Registry, promhttp.HandlerOpts{}))
}
func Serve(ctx context.Context, addr string, handler http.Handler, tlsCert, tlsKey string, policy clientip.Policy) error {
	s := &http.Server{Addr: addr, Handler: Middleware(handler, policy), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 * 1024}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = s.Shutdown(shutdown)
		case <-done:
		}
	}()
	var e error
	if tlsCert != "" {
		e = s.ListenAndServeTLS(tlsCert, tlsKey)
	} else {
		e = s.ListenAndServe()
	}
	close(done)
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
