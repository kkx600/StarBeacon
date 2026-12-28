package rollout

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/enginehealth"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/protocolcap"
)

func validUpgrade() UpgradeCreate {
	return UpgradeCreate{ID: "upgrade_test", Spec: UpgradeSpec{Name: "升级到 v1.1.0", Product: ProductCollector, Version: "v1.1.0", Sensors: []string{"a", "b", "c"},
		Schedule: Schedule{CanaryCount: 1, BatchSize: 2, ObservationSeconds: 60, TimeoutSeconds: 3600}}}
}

func TestUpgradeSpecFixesTargetsVersionAndBatches(t *testing.T) {
	c := validUpgrade()
	if c.Validate() != nil || c.Spec.Batch(0, 3) != 0 || c.Spec.Batch(2, 3) != 1 {
		t.Fatal("合法的升级任务被拒绝或批次不符")
	}
	single := validUpgrade()
	single.Spec.Sensors = []string{"a"}
	if single.Validate() != nil {
		t.Fatal("不能只升级一台")
	}
	engine := validUpgrade()
	engine.Spec.Product, engine.Spec.Version = ProductEngine, ""
	if engine.Validate() != nil {
		t.Fatal("检测引擎升级不需要填写版本")
	}
	for i, change := range []func(*UpgradeCreate){
		func(c *UpgradeCreate) { c.ID = "/" }, func(c *UpgradeCreate) { c.Spec.Name = " " }, func(c *UpgradeCreate) { c.Spec.Product = "plugin" }, func(c *UpgradeCreate) { c.Spec.Version = "" },
		func(c *UpgradeCreate) { c.Spec.Product = ProductEngine }, func(c *UpgradeCreate) { c.Spec.Sensors = nil }, func(c *UpgradeCreate) { c.Spec.Sensors = []string{"a", "a", "b"} }, func(c *UpgradeCreate) { c.Spec.Sensors[0] = "/" },
		func(c *UpgradeCreate) { c.Spec.CanaryCount = 4 }, func(c *UpgradeCreate) { c.Spec.ObservationSeconds = 10 }, func(c *UpgradeCreate) { c.Spec.TimeoutSeconds = 60 },
	} {
		c := validUpgrade()
		change(&c)
		if c.Validate() == nil {
			t.Fatal("接受了无效的升级任务", i)
		}
	}
}

func TestUpgradeAnomalyComparesWithStateBeforeUpgrade(t *testing.T) {
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	number := func(v float64) *float64 { return &v }
	capture := func(packets, drops int) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"quality":{"counters":[{"key":"capture.kernel_packets","delta":"%d"},{"key":"capture.kernel_drops","delta":"%d"}]}}`, packets, drops))
	}
	healthy := func() model.HostHealth {
		return model.HostHealth{Version: "v1.1.0", ObservedAt: now, CPUPercent: number(20), MemoryPercent: number(40), Capture: capture(10000, 10),
			EngineHealth: &enginehealth.Report{State: "observed"}, ProtocolCapabilities: &protocolcap.Report{EngineVersion: "8.0.10"}}
	}
	limits := Limits{Memory: 90, CPU: 90}
	upgraded := now.Add(-time.Minute)
	target := UpgradeTarget{UpgradedAt: &upgraded, ToVersion: "8.0.10"}
	collector, engine := validUpgrade().Spec, validUpgrade().Spec
	engine.Product, engine.Version = ProductEngine, ""
	base := Measure(healthy(), limits)
	if base != (Baseline{Engine: true, DropBPS: 10}) || Measure(model.HostHealth{}, limits) != (Baseline{}) {
		t.Fatal("升级前的运行情况不符", base)
	}
	for _, tc := range []struct {
		name, want string
		spec       UpgradeSpec
		change     func(*model.HostHealth, *Baseline)
	}{
		{"运行正常", "", collector, func(*model.HostHealth, *Baseline) {}},
		{"程序版本不符", "version_changed", collector, func(h *model.HostHealth, _ *Baseline) { h.Version = "v1.0.0" }},
		{"引擎版本不符", "version_changed", engine, func(h *model.HostHealth, _ *Baseline) { h.ProtocolCapabilities.EngineVersion = "8.0.7" }},
		{"引擎版本尚未核对", "", engine, func(h *model.HostHealth, _ *Baseline) { h.ProtocolCapabilities = nil }},
		{"引擎停止检测", "engine_health_failed", collector, func(h *model.HostHealth, _ *Baseline) { h.EngineHealth.State = "unavailable" }},
		{"升级前就没有检测", "", collector, func(h *model.HostHealth, b *Baseline) { h.EngineHealth, b.Engine = nil, false }},
		{"内存超过告警线", "resources_exceeded", collector, func(h *model.HostHealth, _ *Baseline) { h.MemoryPercent = number(95) }},
		{"升级前已经超过", "", collector, func(h *model.HostHealth, b *Baseline) { h.CPUPercent, b.Resources = number(99), true }},
		{"丢包率升高", "packet_loss", collector, func(h *model.HostHealth, _ *Baseline) { h.Capture = capture(10000, 200) }},
		{"升级前同样丢包", "", collector, func(h *model.HostHealth, b *Baseline) { h.Capture, b.DropBPS = capture(10000, 200), 150 }},
		{"出现新的错误", "errors_reported", collector, func(h *model.HostHealth, _ *Baseline) { h.Errors = []string{"磁盘空间不足"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, b := healthy(), base
			tc.change(&h, &b)
			if code, waiting := Anomaly(tc.spec, target, b, limits, h, now, now); code != tc.want || waiting {
				t.Fatal(code, waiting)
			}
		})
	}
	if code, _ := Anomaly(collector, target, base, limits, healthy(), now.Add(-2*time.Minute), now); code != "heartbeat_lost" {
		t.Fatal("没有心跳时未报告异常", code)
	}
	stale := healthy()
	stale.ObservedAt = upgraded.Add(-time.Second)
	if code, waiting := Anomaly(collector, target, base, limits, stale, now, now); code != "" || !waiting {
		t.Fatal("升级前的心跳被当作升级后的结果", code)
	}
}
