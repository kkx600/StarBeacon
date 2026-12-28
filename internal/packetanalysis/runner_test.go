package packetanalysis

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRunnerWaitsForVerificationBeforeParsing(t *testing.T) {
	runner := &Runner{ready: make(chan struct{})}
	if state := runner.Catalog().State; state != "unavailable" {
		t.Fatal("解析环境尚未核验却显示可用", state)
	}
	input := filepath.Join(t.TempDir(), "input.pcapng")
	if err := os.WriteFile(input, make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := runner.Parse(ctx, input, "", func(Packet) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("核验完成前不应启动解析", err)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if err := runner.Verify(stopped); err != nil {
		t.Fatal("平台停止时核验不应报错", err)
	}
}
