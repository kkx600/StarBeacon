package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/rulepolicy"
)

func TestNativeRuleExceptionExpiryReloadsAndReadsBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	engine, transaction := nativeRuleControl(t, ctx, nativeRuleControlOptions{managedThreshold: true})
	now := time.Now().UTC()
	expires := now.Add(3 * time.Second)
	text, err := rulepolicy.Encode(recoveryTarget, rulepolicy.Policy{Author: "fixture_author", RegisteredAt: now, Entries: []rulepolicy.Entry{{
		SID: 1000002, Kind: "suppress", Track: "by_src", Ranges: []string{"192.0.2.10/32"}, Reason: "夹具内降噪", ExpiresAt: expires,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := durableFile(transaction.Path, []byte(text)); err != nil {
		t.Fatal(err)
	}
	capture := engine.Capture
	applied, err := capture.replaceRuleThreshold(ctx, text)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.reloadAndRead(ctx, 1); err != nil {
		t.Fatal(err)
	}
	rulesSHA := control.Digest([]byte(text))
	capture.confirmRulePolicy(rulesSHA, applied)
	path := filepath.Join(capture.root, "threshold.config")
	active, err := os.ReadFile(path)
	if err != nil || applied.Active != 1 || applied.Declarations == nil || applied.Declarations.Suppressions != 1 ||
		!strings.Contains(string(active), "sig_id 1000002") || applied.ThresholdSHA256 != control.Digest(active) {
		t.Fatalf("实际生效的例外未通过回读：%+v / %v", applied, err)
	}
	before, err := socketCommand(ctx, engine.Config.SuricataSocket, "ruleset-reload-time", nil)
	if err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(time.Until(expires) + 200*time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	capture.refreshExpiredRulePolicy(ctx)
	after, err := socketCommand(ctx, engine.Config.SuricataSocket, "ruleset-reload-time", nil)
	state := capture.Snapshot().RulePolicy
	effective, readErr := os.ReadFile(path)
	if err != nil || readErr != nil || string(after) == string(before) || len(effective) != 0 || state == nil ||
		state.Active != 0 || state.Declarations == nil || state.Declarations.Suppressions != 0 ||
		state.NextExpiry != nil || state.ThresholdSHA256 != control.Digest(nil) || !state.AppliedAt.After(expires) {
		t.Fatalf("到期未从运行引擎确认回读：%+v / %v / %v", state, err, readErr)
	}
	if current, err := ruleFileDigest(transaction.Path, 900*1024); err != nil || current != rulesSHA {
		t.Fatal("过期窗口不应改写发布包字节", err)
	}
}
