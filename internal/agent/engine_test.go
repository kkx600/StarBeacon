package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/gatewayblock"
)

func TestEmergencyGatewayCommandRequiresLocalGatewayAndValidLease(t *testing.T) {
	engine := &Engine{}
	if slices.Contains(engine.Capabilities(), gatewayblock.RevokeKind) {
		t.Fatal("未配置网关的采集器声明了撤销能力")
	}
	now := time.Now().UTC()
	command := control.Command{Kind: gatewayblock.RevokeKind, IssuedAt: now, ExpiresAt: now.Add(gatewayblock.DispatchWindow)}
	if _, code, err := engine.Execute(t.Context(), command); code != "invalid_gateway_revocation" || !errors.Is(err, gatewayblock.ErrInput) {
		t.Fatal("无效的撤销命令未在访问设备前拒绝", code, err)
	}
	payload, err := json.Marshal(gatewayblock.Revocation{
		OriginalTaskID: "task_fixture", ConfigSHA256: control.Digest([]byte("配置")), LeaseUntil: now.Add(20 * time.Second),
		Flow: gatewayblock.Flow{SourceIP: netip.MustParseAddr("192.0.2.12"), SourcePort: 42201,
			DestinationIP: netip.MustParseAddr("192.0.2.22"), DestinationPort: 8080, Transport: "tcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	command.Payload = payload
	if _, code, err := engine.Execute(t.Context(), command); code != "gateway_unavailable" || !errors.Is(err, gatewayblock.ErrUnavailable) {
		t.Fatal("缺失的网关错误没有明确返回", code, err)
	}
	engine.GatewayBlock = gatewayblock.NewService(filepath.Join(t.TempDir(), "gateway.json"))
	if !slices.Contains(engine.Capabilities(), gatewayblock.RevokeKind) {
		t.Fatal("已配置网关的采集器缺少撤销能力")
	}
}

func TestNativeSuricataRuleValidation(t *testing.T) {
	binary := os.Getenv("SB_TEST_SURICATA_BINARY")
	path := os.Getenv("SB_TEST_SURICATA_CONFIG")
	if binary == "" || path == "" {
		t.Skip("原生引擎测试需明确指定 Suricata 8.0.7 二进制与受信任配置")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	engine := &Engine{Config: config.Config{Mode: "development", SuricataBinary: binary, SuricataConfig: path, StatePath: filepath.Join(t.TempDir(), "state.db")}}
	for _, tc := range []struct {
		name, text string
		valid      bool
	}{{"valid", `alert http any any -> any any (msg:"StarBeacon native validation"; flow:established,to_server; http.uri; content:"/starbeacon/validation"; sid:1000001; rev:1;)`, true}, {"invalid", `alert http any any -> any any (msg:"StarBeacon invalid"; no_such_keyword; sid:1000002; rev:1;)`, false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := control.RulePackage{PackageID: "rules_native", Revision: 1, EngineVersion: "8.0.7", Text: tc.text, SHA256: control.Digest([]byte(tc.text))}
			payload, _ := json.Marshal(p)
			raw, code, err := engine.Execute(ctx, control.Command{Kind: "rules.validate", Payload: payload})
			if tc.valid {
				if err != nil {
					t.Fatal("真实引擎验证失败", code, err, string(raw))
				}
				var out struct{ Syntax, Replay string }
				if json.Unmarshal(raw, &out) != nil || out.Syntax != "passed" || out.Replay != "not_run" {
					t.Fatal("装载检查与回放状态混淆")
				}
			} else if err == nil || code != "engine_validation_failed" {
				t.Fatal("真实引擎未拒绝未知关键词", code, err)
			}
		})
	}
}

func TestSocketDecoderHandlesFragmentedReply(t *testing.T) {
	dir, err := os.MkdirTemp("", "sb-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "suricata.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		decoder := json.NewDecoder(conn)
		var request map[string]any
		if err = decoder.Decode(&request); err != nil {
			done <- err
			return
		}
		if request["version"] != "0.2" {
			done <- os.ErrInvalid
			return
		}
		if _, err = conn.Write([]byte(`{"return":"OK"}` + "\n")); err != nil {
			done <- err
			return
		}
		if err = decoder.Decode(&request); err != nil {
			done <- err
			return
		}
		for _, p := range []string{`{"ret`, `urn":"OK","message":[{"rules_loaded":1,`, `"rules_failed":0}]}` + "\n"} {
			if _, err = conn.Write([]byte(p)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, err := socketCommand(ctx, path, "ruleset-stats", nil)
	if err != nil || !json.Valid(raw) {
		t.Fatal("分段 socket 回复解码失败", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestEngineVersionOnlyHasAMinimum(t *testing.T) {
	for _, v := range []string{"This is Suricata version 8.0.6 RELEASE", "This is Suricata version 7.0.12 RELEASE", "Suricata 8.0.9"} {
		if contract.EngineSupported(engineVersion([]byte(v))) {
			t.Fatal("误接受低版本或无法识别的输出", v)
		}
	}
	if engineVersion([]byte("This is Suricata version 8.0.7 RELEASE\n")) != "8.0.7" || engineVersion([]byte("This is Suricata version 8.0.9 RELEASE\n")) != "8.0.9" || !contract.EngineSupported(engineVersion([]byte("This is Suricata version 9.0.0-dev (rev 1a2b3c4d)\n"))) {
		t.Fatal("达到最低版本的引擎未被接受")
	}
}
