package upgradeapi

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/clientip"
	"github.com/kkx600/StarBeacon/internal/httpapi"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

type bench struct {
	t      *testing.T
	desk   upgrade.Desk
	key    ed25519.PrivateKey
	audits []string
	refuse bool
	server http.Handler
}

func newBench(t *testing.T) *bench {
	t.Helper()
	root := t.TempDir()
	if _, err := upgrade.GenerateKeys(root); err != nil {
		t.Fatal(err)
	}
	key, err := upgrade.LoadPrivateKey(root + "/release.key")
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, key: key, desk: upgrade.Desk{Inbox: root + "/inbox", Report: root + "/status", PublicKey: root + "/release.pub"}}
	b.serve()
	return b
}

func (b *bench) serve() {
	m := http.NewServeMux()
	Handler{Desk: b.desk, Product: upgrade.ProductPlatform, Audit: func(_ *http.Request, action, target string) error {
		if b.refuse {
			return errors.New("审计不可用")
		}
		b.audits = append(b.audits, action+" "+target)
		return nil
	}}.Register(m, "/upgrade", func(admin bool, next http.HandlerFunc) http.HandlerFunc {
		if !admin {
			b.t.Error("升级接口必须限定管理员")
		}
		return next
	})
	b.server = httpapi.Middleware(m, clientip.Policy{})
}

func (b *bench) call(method, path string, body io.Reader) (int, map[string]any) {
	b.t.Helper()
	request := httptest.NewRequest(method, "/upgrade"+path, body)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	b.server.ServeHTTP(response, request)
	var out map[string]any
	_ = json.Unmarshal(response.Body.Bytes(), &out)
	return response.Code, out
}

func (b *bench) pack(product, version string, key ed25519.PrivateKey) []byte {
	b.t.Helper()
	directory, output := b.t.TempDir(), filepath.Join(b.t.TempDir(), "package.zip")
	if err := os.WriteFile(directory+"/README.md", []byte(version), 0644); err != nil {
		b.t.Fatal(err)
	}
	if _, err := upgrade.Seal(directory, upgrade.Manifest{Product: product, Version: version, Commit: strings.Repeat("a", 40), Arch: "amd64", BuiltAt: time.Unix(1_800_000_000, 0)}, key); err != nil {
		b.t.Fatal(err)
	}
	if err := upgrade.Archive(directory, output); err != nil {
		b.t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		b.t.Fatal(err)
	}
	return raw
}

func (b *bench) publish(s upgrade.State) {
	b.t.Helper()
	s.SchemaVersion, s.Product, s.Mode = 1, upgrade.ProductPlatform, upgrade.ModeDocker
	if err := upgrade.Publish(b.desk.Report, s); err != nil {
		b.t.Fatal(err)
	}
}

func TestUploadConfirmAndSubmit(t *testing.T) {
	b := newBench(t)
	if code, out := b.call("GET", "", nil); code != 200 || out["enabled"] != true || out["package"] != nil || out["key_id"] == "" {
		t.Fatalf("初始状态：%d %v", code, out)
	}
	if code, out := b.call("POST", "/apply", strings.NewReader(`{"version":"v1.1.0"}`)); code != 409 || out["code"] != "upgrade_target_changed" {
		t.Errorf("没有升级包时：%d %v", code, out)
	}
	if code, out := b.call("PUT", "/package", bytes.NewReader(b.pack(upgrade.ProductPlatform, "v1.1.0", b.key))); code != 200 || out["version"] != "v1.1.0" {
		t.Fatalf("上传：%d %v", code, out)
	}
	previous := upgrade.Release{Version: "v0.9.0"}
	b.publish(upgrade.State{Previous: &previous, History: []upgrade.Operation{{ID: "op", Kind: upgrade.KindUpgrade, Phase: upgrade.PhaseDone, Backup: "/var/backups/secret.dump"}}})
	raw := httptest.NewRecorder()
	b.server.ServeHTTP(raw, httptest.NewRequest("GET", "/upgrade", nil))
	if strings.Contains(raw.Body.String(), "secret.dump") {
		t.Error("状态中不应包含主机上的备份路径")
	}
	// 页面上看到的版本与实际不一致时不能执行。
	for _, version := range []string{"v1.0.9", ""} {
		if code, _ := b.call("POST", "/apply", strings.NewReader(`{"version":"`+version+`"}`)); code != 409 {
			t.Errorf("目标版本 %q：%d", version, code)
		}
	}
	if code, _ := b.call("POST", "/apply", strings.NewReader(`{"version":"v1.1.0","force":true}`)); code != 400 {
		t.Errorf("未知字段：%d", code)
	}
	if code, out := b.call("POST", "/apply", strings.NewReader(`{"version":"v1.1.0"}`)); code != 202 || out["version"] != "v1.1.0" {
		t.Fatalf("提交：%d %v", code, out)
	}
	if code, out := b.call("GET", "", nil); code != 200 || out["pending"] != true {
		t.Errorf("提交之后应显示等待：%v", out)
	}
	// 请求被取走之前不接受第二个请求，也不能换包。
	for _, item := range []struct{ method, path, body string }{{"POST", "/rollback", `{"version":"v0.9.0"}`}, {"PUT", "/package", "x"}, {"DELETE", "/package", ""}} {
		if code, out := b.call(item.method, item.path, strings.NewReader(item.body)); code != 409 || out["code"] != "upgrade_busy" {
			t.Errorf("%s %s：%d %v", item.method, item.path, code, out)
		}
	}
	if want := "upload platform|apply v1.1.0"; !strings.HasPrefix(strings.Join(b.audits, "|"), want) {
		t.Errorf("审计：%v", b.audits)
	}
}

func TestRollbackAndDiscard(t *testing.T) {
	b := newBench(t)
	if code, _ := b.call("POST", "/rollback", strings.NewReader(`{"version":"v1.0.0"}`)); code != 409 {
		t.Errorf("没有上一版本时：%d", code)
	}
	b.call("PUT", "/package", bytes.NewReader(b.pack(upgrade.ProductPlatform, "v1.1.0", b.key)))
	if code, _ := b.call("DELETE", "/package", nil); code != 204 {
		t.Errorf("删除：%d", code)
	}
	if _, out := b.call("GET", "", nil); out["package"] != nil {
		t.Error("删除后仍显示升级包")
	}
	b.publish(upgrade.State{Previous: &upgrade.Release{Version: "v1.0.0"}})
	if code, _ := b.call("POST", "/rollback", strings.NewReader(`{"version":"v1.0.0"}`)); code != 202 {
		t.Errorf("回退：%d", code)
	}
}

func TestStuckUpgradeBlocksFurtherChanges(t *testing.T) {
	b := newBench(t)
	b.publish(upgrade.State{Previous: &upgrade.Release{Version: "v1.0.0"}, Operation: &upgrade.Operation{ID: "op", Kind: upgrade.KindUpgrade, Phase: upgrade.PhaseStuck, Message: "启动原版本失败"}})
	if _, out := b.call("GET", "", nil); out["active"] == nil {
		t.Error("需要人工处理的升级应当显示")
	}
	if code, out := b.call("POST", "/rollback", strings.NewReader(`{"version":"v1.0.0"}`)); code != 409 || out["code"] != "upgrade_busy" {
		t.Errorf("%d %v", code, out)
	}
	if err := os.WriteFile(b.desk.Report+"/status.json", []byte("{"), 0644); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.call("GET", "", nil); code != 503 {
		t.Errorf("状态损坏时：%d", code)
	}
}

func TestUntrustedPackagesAreRejectedWithReason(t *testing.T) {
	b := newBench(t)
	other := t.TempDir()
	if _, err := upgrade.GenerateKeys(other); err != nil {
		t.Fatal(err)
	}
	foreign, err := upgrade.LoadPrivateKey(other + "/release.key")
	if err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string]struct {
		content []byte
		reason  string
	}{
		"其他来源签名": {b.pack(upgrade.ProductPlatform, "v1.1.0", foreign), "签名不受信任"},
		"没有签名":   {b.pack(upgrade.ProductPlatform, "v1.1.0", nil), "没有签名"},
		"采集器的包":  {b.pack(upgrade.ProductCollector, "v1.1.0", b.key), "采集器"},
		"不是升级包":  {[]byte("not a zip"), "损坏"},
	} {
		if code, out := b.call("PUT", "/package", bytes.NewReader(item.content)); code != 422 || !strings.Contains(out["message"].(string), item.reason) {
			t.Errorf("%s：%d %v", name, code, out)
		}
	}
	if entries, _ := os.ReadDir(b.desk.Inbox); len(entries) != 0 {
		t.Errorf("被拒绝的包留在了磁盘上：%v", entries)
	}
	b.refuse = true
	if code, _ := b.call("PUT", "/package", bytes.NewReader(b.pack(upgrade.ProductPlatform, "v1.1.0", b.key))); code != 503 {
		t.Errorf("审计不可用时不应执行：%d", code)
	}
}

func TestUnavailableHostsExplainWhy(t *testing.T) {
	b := newBench(t)
	if err := os.WriteFile(b.desk.PublicKey, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, out := b.call("GET", "", nil); out["enabled"] != false || !strings.Contains(out["reason"].(string), "发布公钥") {
		t.Errorf("没有公钥：%v", out)
	}
	b.desk = upgrade.Desk{}
	b.serve()
	if code, out := b.call("GET", "", nil); code != 200 || out["enabled"] != false || out["version"] == "" {
		t.Errorf("没有升级服务：%d %v", code, out)
	}
	for _, path := range []string{"PUT /package", "DELETE /package", "POST /apply"} {
		method, target, _ := strings.Cut(path, " ")
		if code, out := b.call(method, target, strings.NewReader("{}")); code != 409 || out["code"] != "upgrade_unavailable" {
			t.Errorf("%s：%d %v", path, code, out)
		}
	}
}

func TestEngineRequestsUseLatestAndRecordedPreviousVersion(t *testing.T) {
	b := newBench(t)
	handler := Handler{Desk: b.desk, Product: upgrade.ProductCollector, Audit: func(_ *http.Request, action, target string) error {
		b.audits = append(b.audits, action+" "+target)
		return nil
	}}
	call := func(serve http.HandlerFunc, version string) int {
		t.Helper()
		request := httptest.NewRequest("POST", "/engine", strings.NewReader(`{"version":"`+version+`"}`))
		request.Header.Set("Content-Type", "application/json")
		// 平台经管理通道提交时，升级记录沿用平台的请求编号。
		request = request.WithContext(model.WithRequestMetadata(request.Context(), model.RequestMetadata{RequestID: "upgrade_from_platform"}))
		response := httptest.NewRecorder()
		serve(response, request)
		return response.Code
	}
	if code := call(handler.EngineRollback(), "8.0.7"); code != 409 {
		t.Fatal("没有上一版本时接受了回退", code)
	}
	b.publish(upgrade.State{Engine: &upgrade.EngineState{Version: "8.0.10", Previous: "8.0.7"}})
	if code := call(handler.EngineRollback(), "8.0.6"); code != 409 {
		t.Fatal("接受了与记录不符的版本", code)
	}
	if code := call(handler.Engine(), "latest"); code != 202 {
		t.Fatal("没有提交引擎升级", code)
	}
	raw, err := os.ReadFile(filepath.Join(b.desk.Inbox, "request.json"))
	var request upgrade.Request
	if err != nil || json.Unmarshal(raw, &request) != nil || request.Action != upgrade.ActionEngine || request.ID != "upgrade_from_platform" {
		t.Fatal("升级请求不符", request, err)
	}
	if code := call(handler.EngineRollback(), "8.0.7"); code != 409 {
		t.Fatal("升级进行中接受了回退", code)
	}
	if last := b.audits[len(b.audits)-1]; last != "engine latest" {
		t.Fatal("没有记录审计", b.audits)
	}
}
