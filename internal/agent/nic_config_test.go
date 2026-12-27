package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/nicconfig"
)

func nicFixture(t *testing.T) *nicService {
	t.Helper()
	root := t.TempDir()
	write := func(path, value string) {
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"eth0", "eth1"} {
		write("sys/"+name+"/type", "1")
		write("sys/"+name+"/mtu", "1500")
		write("sys/"+name+"/flags", "0x1003")
		write("sys/"+name+"/device/vendor", "1")
	}
	return &nicService{request: filepath.Join(root, "nic/request.json"), result: filepath.Join(root, "result.json"), interval: 5 * time.Millisecond, wait: 300 * time.Millisecond,
		capture: func() []string { return []string{"eth1"} }, audit: func(context.Context, string, string, string) error { return nil },
		system: nicconfig.System{Sys: filepath.Join(root, "sys"), Proc: filepath.Join(root, "proc"), Run: func(string, ...string) ([]byte, error) { return nil, errors.New("没有命令") },
			Addresses: func(name string) ([]netip.Prefix, error) {
				if name == "eth0" {
					return []netip.Prefix{netip.MustParsePrefix("192.0.2.5/24")}, nil
				}
				return nil, nil
			}}}
}

func putNIC(s *nicService, name, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/local/v1/network/interfaces/x/config", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("name", name)
	w := httptest.NewRecorder()
	s.save(w, r)
	return w
}

const nicBody = `{"up":true,"mtu":9000,"coalesce":false,"receive_only":true,"rx_ring":0}`

func TestNICSettingsWaitForPrivilegedUnit(t *testing.T) {
	s := nicFixture(t)
	// 特权单元没有启用时明确说明，期望配置仍然保留。
	if w := putNIC(s, "eth1", nicBody); w.Code != 503 || !strings.Contains(w.Body.String(), "starbeacon-nic.path") {
		t.Fatal(w.Code, w.Body)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			var request nicconfig.Request
			if nicconfig.ReadFile(s.request, &request) == nil && request.Revision == 2 {
				_ = nicconfig.WriteFile(s.result, nicconfig.Result{Revision: 2, AppliedAt: time.Now(), Interfaces: map[string]nicconfig.Outcome{"eth1": {Message: "驱动不支持"}}}, 0o644)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	w := putNIC(s, "eth1", nicBody)
	<-done
	var view nicView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Outcome == nil || view.Outcome.Applied || view.Settings.MTU != 9000 || view.State.MTU != 1500 || !view.Capturing {
		t.Fatal("没有返回执行结果与实际状态", w.Code, w.Body)
	}
}

func TestNICSettingsRejectUnsafeChanges(t *testing.T) {
	s := nicFixture(t)
	for name, row := range map[string]struct {
		nic, body, code string
		status          int
	}{
		"管理网卡":  {"eth0", nicBody, "interface_protected", 409},
		"停用采集口": {"eth1", strings.Replace(nicBody, `"up":true`, `"up":false`, 1), "interface_capturing", 409},
		"越界":    {"eth1", strings.Replace(nicBody, "9000", "99", 1), "invalid_interface_config", 400},
		"缺字段名":  {"eth1", `{"up":true,"mtu":1500,"shell":"id"}`, "invalid_interface_config", 400},
		"网卡名":   {"eth1;id", nicBody, "invalid_interface_config", 400},
	} {
		if w := putNIC(s, row.nic, row.body); w.Code != row.status || !strings.Contains(w.Body.String(), row.code) {
			t.Error(name, w.Code, w.Body)
		}
	}
	s.audit = func(context.Context, string, string, string) error { return errors.New("审计不可用") }
	if w := putNIC(s, "eth1", nicBody); w.Code != 503 {
		t.Fatal("审计失败仍然继续", w.Code)
	}
	if _, err := os.Stat(s.request); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("被拒绝的请求写入了期望配置", err)
	}
}
