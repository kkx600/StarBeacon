package rulepolicy

import (
	"strings"
	"testing"
	"time"
)

func TestPolicyDeclarationsKeepPassAndThresholdSourcesDistinct(t *testing.T) {
	const rules = `pass ip any any -> any any (msg:"受控策略声明"; sid:600;)
alert ip any any -> any any (msg:"noalert; threshold: message only"; sid:601;)
alert ip any any -> any any (msg:"静默声明"; noalert; sid:602;)
alert ip any any -> any any (msg:"频次声明"; detection_filter:track by_src,count 3,seconds 10; sid:603;)
# pass ip any any -> any any (sid:604;)`
	config := []byte("suppress gen_id 1, sig_id 601, track by_src, ip 192.0.2.10\n" +
		"event_filter gen_id 1, \\\nsig_id 602, type limit, track by_src, count 3, seconds 5\n" +
		"rate_filter gen_id 1, sig_id 603, track by_src, count 3, seconds 5\n" +
		"# threshold gen_id 1, sig_id 604\n")
	got, err := InspectDeclarations(rules, config)
	if err != nil || got.Pass != 1 || got.NoAlert != 1 || got.RateLimited != 1 ||
		got.Suppressions != 1 || got.Thresholds != 1 || got.RateFilters != 1 {
		t.Fatalf("规则声明或辅助文件来源归类错误：%+v / %v", got, err)
	}
}

const baseRules = `alert tcp any any -> any any (msg:"夹具"; sid:501; rev:1;)
alert tcp any any -> any any (msg:"另一个夹具"; sid:502; rev:1;)`

func TestPolicyCompilationPreservesSignedIntentAndRestoresAtExpiry(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	policy := Policy{Author: "admin_fixture", RegisteredAt: now, Entries: []Entry{
		{SID: 502, Kind: "threshold", Track: "by_rule", Mode: "limit", Count: 5, Seconds: 60, Reason: "降低重复告警", ExpiresAt: now.Add(2 * time.Hour)},
		{SID: 501, Kind: "suppress", Track: "by_src", Ranges: []string{"192.0.2.8/24", "192.0.2.1/24"}, Reason: "已登记测试主机", ExpiresAt: now.Add(time.Hour)},
	}}
	text, err := Encode(baseRules, policy)
	if err != nil {
		t.Fatal(err)
	}
	base, snapshot, err := Split(text)
	if err != nil || base != baseRules || snapshot.Author != policy.Author || snapshot.Entries[0].SID != 501 || len(snapshot.Entries[0].Ranges) != 1 {
		t.Fatal("冻结规则意图错误", err, snapshot)
	}
	baseline := []byte("# 本机阈值\n")
	compiled, next, err := Render(snapshot, baseline, now)
	if err != nil || next == nil || !next.Equal(now.Add(time.Hour)) ||
		!strings.Contains(string(compiled), "suppress gen_id 1, sig_id 501, track by_src, ip 192.0.2.0/24") ||
		!strings.Contains(string(compiled), "threshold gen_id 1, sig_id 502, type limit, track by_rule, count 5, seconds 60") {
		t.Fatal("抑制与阈值应编译为不同的原生指令", err, string(compiled))
	}
	after, next, err := Render(snapshot, baseline, now.Add(time.Hour))
	if err != nil || next == nil || !next.Equal(now.Add(2*time.Hour)) || strings.Contains(string(after), "sig_id 501") {
		t.Fatal("边界时刻仍保留到期的抑制", err, string(after))
	}
	after, next, err = Render(snapshot, baseline, now.Add(3*time.Hour))
	if err != nil || next != nil || string(after) != string(baseline) {
		t.Fatal("到期未恢复本机基线", err, string(after))
	}
	if _, _, err := Split(text + "\n# 附加材料"); err == nil {
		t.Fatal("不完整的不可变例外结构被接受")
	}
	if _, _, err := Render(snapshot, []byte("threshold gen_id 1, \\\nsig_id 0501, type limit, track by_src, count 1, seconds 60\n"), now); err == nil {
		t.Fatal("覆盖本机阈值应当拒绝")
	}
}

func TestPolicyRejectsUnknownSIDAndDirectiveInjection(t *testing.T) {
	now := time.Now().UTC()
	good := Entry{SID: 501, Kind: "suppress", Track: "by_src", Ranges: []string{"192.0.2.0/24"}, Reason: "测试例外", ExpiresAt: now.Add(time.Hour)}
	for _, edit := range []func(*Entry){
		func(v *Entry) { v.SID = 999 },
		func(v *Entry) { v.Kind = "rate_filter" },
		func(v *Entry) { v.Track = "by_src\nrate_filter" },
		func(v *Entry) { v.Ranges = []string{"0.0.0.0/0"} },
		func(v *Entry) { v.Ranges = []string{"192.0.2.0/24\nthreshold"} },
		func(v *Entry) { v.ExpiresAt = now },
	} {
		candidate := good
		edit(&candidate)
		if _, err := Encode(baseRules, Policy{Author: "admin_fixture", RegisteredAt: now, Entries: []Entry{candidate}}); err == nil {
			t.Fatal("不支持的例外进入了签名候选", candidate)
		}
	}
}
