//go:build integration && keycloak

package integration

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/clientip"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/platform"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/redis/go-redis/v9"
	"golang.org/x/net/html"
)

func fixtureForm(t *testing.T, page *http.Response, id, origin string) string {
	t.Helper()
	defer page.Body.Close()
	if page.StatusCode != http.StatusOK {
		t.Fatalf("身份提供方表单状态为 %d", page.StatusCode)
	}
	document, err := html.Parse(page.Body)
	require(t, err)
	for node := range document.Descendants() {
		if node.Type != html.ElementNode || node.Data != "form" {
			continue
		}
		var formID, action string
		for _, attr := range node.Attr {
			if attr.Key == "id" {
				formID = attr.Val
			}
			if attr.Key == "action" {
				action = attr.Val
			}
		}
		if formID == id && strings.HasPrefix(action, origin+"/") {
			return action
		}
	}
	t.Fatalf("身份提供方缺少预期表单 %s", id)
	return ""
}

func fixtureOTP(secret string, at time.Time) string {
	mac := hmac.New(sha1.New, []byte(secret))
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/30))
	_, _ = mac.Write(counter[:])
	value := mac.Sum(nil)
	offset := int(value[len(value)-1] & 15)
	number := (binary.BigEndian.Uint32(value[offset:offset+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", number)
}

// 单独的 Keycloak 容器、PostgreSQL 测试库与 Redis 验证授权码、OTP 及外部组。
func TestGovernanceKeycloakHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const platformOrigin = "http://127.0.0.1:8089"
	const providerOrigin = "http://127.0.0.1:8080"
	var settings struct {
		governance.OIDCProvider
		Username string `json:"username"`
		Password string `json:"password"`
		OTP      string `json:"otp_secret"`
		Subject  string `json:"subject"`
	}
	config, err := os.ReadFile(os.Getenv("SB_TEST_KEYCLOAK_FIXTURE"))
	require(t, err)
	require(t, json.Unmarshal(config, &settings))
	if settings.Issuer != providerOrigin+"/realms/starbeacon-acceptance" || settings.Subject == "" || settings.OTP == "" || settings.Password == "" {
		t.Fatal("拒绝使用验收域以外的身份提供方")
	}
	redisOptions, err := redis.ParseURL(os.Getenv("SB_REDIS_URL"))
	require(t, err)
	cache := redis.NewClient(redisOptions)
	t.Cleanup(func() { _ = cache.Close() })
	f, admin, _, _ := accountFixture(t, ctx)
	settings.Tenant = admin.TenantID
	identity, err := governance.NewOIDC([]governance.OIDCProvider{settings.OIDCProvider}, platformOrigin, cache, true)
	require(t, err)
	member, _ := governanceMember(t, ctx, f.Runtime, admin, "统一身份验收账号")
	require(t, f.Runtime.SaveFederationLink(ctx, admin, governance.FederationLink{
		UserID: member.ID, Issuer: settings.Issuer, Subject: settings.Subject, Enabled: true,
	}))
	mapping := governance.GroupMapping{Group: "/audit-team", RoleID: governance.Auditor, Priority: 10, Enabled: true}
	require(t, f.Runtime.SaveFederationGroup(ctx, admin, mapping))
	api := &platform.API{DB: f.Runtime, Auth: httpapi.NewAuth(f.Runtime, cache, platformOrigin, "it_keycloak_session", false), OIDC: identity}
	server := httptest.NewUnstartedServer(httpapi.Middleware(api.Handler(), clientip.Policy{}))
	require(t, server.Listener.Close())
	server.Listener, err = net.Listen("tcp", "127.0.0.1:8089")
	require(t, err)
	server.Start()
	t.Cleanup(server.Close)
	jar, err := cookiejar.New(nil)
	require(t, err)
	browser := &http.Client{Jar: jar, Timeout: 15 * time.Second, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == "127.0.0.1:8089" && !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	test := &liveHTTP{t: t, ctx: ctx, client: browser, origin: platformOrigin, prefix: "/api/v1"}
	var begin struct {
		URL string `json:"url"`
	}
	test.request("POST", "/auth/oidc/start", "", map[string]string{"tenant_id": admin.TenantID, "return_to": "/system/audit/operations"}, &begin, 200)
	if !strings.HasPrefix(begin.URL, settings.Issuer+"/") {
		t.Fatal("统一登录未转到配置的 Keycloak 实例")
	}
	page, err := browser.Get(begin.URL)
	require(t, err)
	login := fixtureForm(t, page, "kc-form-login", providerOrigin)
	page, err = browser.PostForm(login, url.Values{"username": {settings.Username}, "password": {settings.Password}})
	require(t, err)
	otp := fixtureForm(t, page, "kc-otp-login-form", providerOrigin)
	test.request("GET", "/auth/me", "", nil, nil, 401)
	page, err = browser.PostForm(otp, url.Values{"otp": {fixtureOTP(settings.OTP, time.Now())}})
	require(t, err)
	page.Body.Close()
	if page.StatusCode != http.StatusSeeOther || page.Header.Get("Location") != "/system/audit/operations" {
		t.Fatalf("统一登录未返回预期工作区：状态 %d，位置 %q", page.StatusCode, page.Header.Get("Location"))
	}
	var principal model.Principal
	test.request("GET", "/auth/me", "", nil, &principal, 200)
	if !principal.Federated || principal.ID != member.ID || principal.GovernanceRole != governance.Auditor || !principal.HasAccess(model.AuditReadAccess) {
		t.Fatal("Keycloak 签名外部组未分配到正确账号和角色")
	}
	test.request("GET", "/audits/operations", "", nil, nil, 200)
	test.request("GET", "/governance/roles", "", nil, nil, 403)
	var logins store.AuditResult
	test.request("GET", "/audits/logins", "", nil, &logins, 200)
	if len(logins.Items) != 1 || logins.Items[0].MFA == nil || !*logins.Items[0].MFA || logins.Items[0].Username != member.Username {
		t.Fatal("统一登录未留下多因素认证审计")
	}
	mapping.Enabled, mapping.ExpectedRevision = false, 1
	require(t, f.Runtime.SaveFederationGroup(ctx, admin, mapping))
	test.request("GET", "/auth/me", "", nil, nil, 401)
}
