package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/console"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	bolt "go.etcd.io/bbolt"
)

func TestConsoleHandlerAcceptsOnlySignedPlatformRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.db")
	wal, err := OpenWAL(path, "tenant_local", "sensor_local", "registration_local", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler := ConsoleHandler(wal, public, path, nil)
	grant := console.Grant{TenantID: "tenant_local", SensorID: "sensor_local", RegistrationID: "registration_local", Username: "admin", SourceIP: "192.0.2.9", RequestID: "req_console", ExpiresAt: time.Now().Add(time.Minute)}
	send := func(method, target, body string, change func(*console.Grant)) *httptest.ResponseRecorder {
		t.Helper()
		g := grant
		if change != nil {
			change(&g)
		}
		token, err := g.Sign(private)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(method, "/api/local/v1/"+target, strings.NewReader(body))
		request.Header.Set(console.GrantHeader, token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://platform.example.invalid")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := send("GET", "health", "", func(g *console.Grant) { g.SensorID = "sensor_other" }); response.Code != 403 {
		t.Fatal("接受了发给其他采集器的授权", response.Code)
	}
	if response := send("GET", "health", "", nil); response.Code != 200 {
		t.Fatal("有效授权不能读取采集器状态", response.Code, response.Body)
	}
	// 修改类请求由平台核对来源，采集器只核对授权；空内容应进入业务校验而不是被当作跨站请求。
	if response := send("PUT", "capture-config", "{}", nil); response.Code != 400 {
		t.Fatal("修改请求没有进入业务校验", response.Code, response.Body)
	}
	for _, target := range []string{"auth/login", "auth/logout"} {
		if response := send("POST", target, "{}", nil); response.Code != 404 {
			t.Fatal("平台通道不应开放本机登录", target, response.Code)
		}
	}
	opened := send("GET", "auth/me", "", func(g *console.Grant) { g.Username = strings.Repeat("管理员", 30) })
	if opened.Code != 200 {
		t.Fatal(opened.Code, opened.Body)
	}
	var audits []LocalAudit
	if err := wal.DB.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("local_audits")).ForEach(func(_, raw []byte) error {
			var audit LocalAudit
			if err := json.Unmarshal(raw, &audit); err != nil {
				return err
			}
			audits = append(audits, audit)
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 || audits[0].Action != "console.open" || audits[0].SourceIP != "192.0.2.9" || audits[0].RequestID != "req_console" || !strings.HasPrefix(audits[0].Username, "平台：管理员") || len(audits[0].Username) > 64 {
		t.Fatal("本机审计没有记录平台管理", audits)
	}
	// 一次性身份在请求结束后失效，不能用于本机登录。
	identity, err := NewLocalIdentity(wal, "local-test-password")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/api/local/v1/health", nil)
	request.Header.Set(console.GrantHeader, "x")
	response := httptest.NewRecorder()
	LocalHandler(wal, httpapi.NewAuth(identity, nil, "", "local", false), path).ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatal("本机入口不应接受平台授权", response.Code)
	}
}
