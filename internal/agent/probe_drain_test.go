package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/control"
)

func TestProbeDrainKeepsConfigurationAndRestoresMarkerAfterRestart(t *testing.T) {
	root := t.TempDir()
	wal, err := OpenWAL(filepath.Join(root, "agent.db"), "tenant_old", "probe_old", "reg_old", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	run, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	drain, err := openProbeDrain(wal, cancel, done)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	settings := control.CaptureSettings{Interfaces: []string{"mirror0"}, Threads: 2, BPFFilter: "ip", Promiscuous: &on}
	engine := &Engine{WAL: wal, Drain: drain, Config: config.Config{StatePath: filepath.Join(root, "agent.db"), EVEPath: filepath.Join(root, "eve.json"), SuricataPIDFile: filepath.Join(root, "engine.pid"), SuricataSocket: filepath.Join(root, "engine.sock")}}
	capture := &CaptureSupervisor{Engine: engine, WAL: wal, root: root, state: CaptureState{CaptureSettings: CaptureSettings(settings), Status: "stopped", Managed: true}}
	capture.state.AppliedSettings = &capture.state.CaptureSettings
	engine.Capture = capture
	input := control.ProbeDrain{OperationID: "drain_owned", SettingsSHA: control.CaptureSettingsDigest(settings)}
	payload, _ := json.Marshal(input)
	raw, _, err := engine.Execute(t.Context(), control.Command{Kind: control.ProbeDrainKind, Payload: payload})
	var proof control.ProbeDrainProof
	if err != nil || json.Unmarshal(raw, &proof) != nil || proof.Validate(input) != nil || run.Err() == nil {
		t.Fatal("排空未冻结原采集配置或未取消新流量入口", err)
	}
	if got := drain.status(capture); got.State != "settling_inputs" {
		t.Fatal(got.State)
	}
	close(done)
	if err := os.WriteFile(engine.Config.EVEPath, []byte("尚未读取\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := drain.status(capture); got.State != "pending_source" {
		t.Fatal(got.State)
	}
	emptyPath := engine.Config.EVEPath + ".empty"
	engine.Config.EVEPath = emptyPath
	if !drain.status(capture).Ready(input, time.Now()) {
		t.Fatal("排空条件已满足，仍未产生回读")
	}
	restarted, stop := context.WithCancel(t.Context())
	defer stop()
	again, err := openProbeDrain(wal, stop, done)
	if err != nil || !again.active() || restarted.Err() == nil {
		t.Fatal("重启后排空标记失效", err)
	}
	engine.Drain = again
	if _, code, err := engine.Execute(t.Context(), control.Command{Kind: "capture.configure"}); err == nil || code != "probe_draining" {
		t.Fatal("排空时允许写入新的采集配置")
	}
}
