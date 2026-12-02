package protocolcap

import (
	"encoding/json"
	"testing"
)

func TestReplayQualificationUsesNativeObservations(t *testing.T) {
	got := ReplayObservations{}
	got.Add(map[string]any{"event_type": "http", "direction": "to_client", "src_port": json.Number("18088"), "dest_port": json.Number("49152"),
		"http": map[string]any{"protocol": "HTTP/1.1", "url": "/private-value"}})
	got.Add(map[string]any{"event_type": "flow", "app_proto": "http", "src_port": json.Number("49153"), "dest_port": json.Number("18088")})
	got.Add(map[string]any{"event_type": "anomaly", "app_proto": "http"})
	got.Add(map[string]any{"event_type": "quic", "quic": map[string]any{"version": json.Number("1")}})
	got.Add(map[string]any{"event_type": "unsupported"})
	got.AddDecoder(map[string]any{"tcp": json.Number("4"), "ipv4": json.Number("3")})
	tests := []struct {
		check Check
		want  string
	}{
		{Check{Protocol: "tcp", Scenario: "normal"}, "observed"},
		{Check{Protocol: "http", Scenario: "anomaly"}, "observed"},
		{Check{Protocol: "http", Scenario: "nonstandard_port", ExpectedPort: 18088}, "observed"},
		{Check{Protocol: "http", Scenario: "nonstandard_port", ExpectedPort: 49152}, "not_observed"},
		{Check{Protocol: "http", Scenario: "nonstandard_port", ExpectedPort: 49153}, "not_observed"},
		{Check{Protocol: "http", Scenario: "version", ExpectedVersion: "HTTP/1.1"}, "observed"},
		{Check{Protocol: "http", Scenario: "encrypted"}, "not_observed"},
		{Check{Protocol: "quic", Scenario: "version", ExpectedVersion: "1"}, "observed"},
		{Check{Protocol: "quic", Scenario: "encrypted"}, "observed"},
	}
	for _, test := range tests {
		test.check.TaskID = "task_fixture"
		o := got[test.check.Protocol]
		if test.check.Validate() != nil || !o.Valid() || test.check.Result(o) != test.want {
			t.Errorf("场景未使用预期的原生证据：%+v / %+v", test.check, o)
		}
	}
	if (Check{TaskID: "task_fixture", Protocol: "http", Scenario: "nonstandard_port", ExpectedPort: 8080}).Validate() == nil ||
		(Check{TaskID: "task_fixture", Protocol: "unsupported", Scenario: "normal"}).Validate() == nil || len(got) != 4 {
		t.Fatal("未知协议或标准端口被误作为资格场景", got)
	}
}

func TestReplayLoggersFollowExplicitEngineConfiguration(t *testing.T) {
	const config = `%YAML 1.1
---
app-layer:
  protocols:
    http:
      enabled: yes
    bittorrent-dht:
      enabled: no
    dns:
      tcp:
        enabled: no
      udp:
        enabled: yes
    ssh:
      enabled: detection-only
`
	got := ReplayLoggers([]byte(config))
	if len(got) != 2 || got[0] != "http" || got[1] != "dns" {
		t.Fatal("重放启用了配置未注册的事务输出", got)
	}
	if len(ReplayLoggers([]byte("outputs: []\n"))) != 0 {
		t.Fatal("最小旧模板引用了可选输出模块")
	}
}
