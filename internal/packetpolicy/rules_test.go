package packetpolicy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func rulePolicy(t *testing.T, rules string) (Policy, error) {
	t.Helper()
	var change Change
	err := json.Unmarshal([]byte(`{"expected_revision":1,"expected_sha256":"`+strings.Repeat("a", 64)+`","policy":{"network_domain":"domain_demo","revision":2,"mode":"full","encrypted_bytes":0,"plain_bytes":65536,"dedup_millis":0,"rules":`+rules+`}}`), &change)
	return change.Policy, err
}

func TestRulesRejectAmbiguousOrUnboundedInput(t *testing.T) {
	for _, valid := range []string{
		`[]`, `[{"ports":["53"],"keep":"metadata"}]`, `[{"ports":["1-65535"],"keep":"none"}]`,
		`[{"networks":["192.0.2.0/24","2001:db8::/32"],"ports":["443","8000-8100"],"protocols":["tls","quic"],"keep":"prefix","bytes":1024}]`,
		`[{"protocols":["http"],"keep":"all"},{"protocols":["tcp"],"keep":"prefix","bytes":67108864}]`,
	} {
		if _, err := rulePolicy(t, valid); err != nil {
			t.Error("合法规则被拒绝", valid, err)
		}
	}
	networks := func(count int) string {
		list := make([]string, count)
		for i := range list {
			list[i] = fmt.Sprintf(`"10.%d.%d.0/24"`, i/256, i%256)
		}
		return `{"keep":"all","networks":[` + strings.Join(list, ",") + `]}`
	}
	for _, invalid := range []string{
		`[{"keep":"all"}]`, `[{"ports":["53"]}]`, `[{"ports":["53"],"keep":"drop"}]`, `[{"ports":["53"],"keep":"all","bytes":2048}]`,
		`[{"ports":["53"],"keep":"prefix"}]`, `[{"ports":["53"],"keep":"prefix","bytes":1023}]`, `[{"ports":["53"],"keep":"prefix","bytes":67108865}]`,
		`[{"ports":["0"],"keep":"all"}]`, `[{"ports":["053"],"keep":"all"}]`, `[{"ports":["65536"],"keep":"all"}]`, `[{"ports":["90-80"],"keep":"all"}]`,
		`[{"ports":["80-80"],"keep":"all"}]`, `[{"ports":["80-"],"keep":"all"}]`, `[{"ports":["80 "],"keep":"all"}]`, `[{"ports":["80","80"],"keep":"all"}]`,
		`[{"networks":["192.0.2.1/24"],"keep":"all"}]`, `[{"networks":["::ffff:192.0.2.0/120"],"keep":"all"}]`, `[{"networks":["192.0.2.0/24","192.0.2.0/24"],"keep":"all"}]`,
		`[{"protocols":["dns"],"keep":"all"}]`, `[{"protocols":["http","http"],"keep":"all"}]`, `[{"protocols":["http"],"keep":"none"}]`,
		`[{"ports":["53"],"keep":"all","action":"x"}]`, `[` + networks(129) + `]`, `[` + networks(100) + `,` + networks(29) + `]`,
		`[` + strings.TrimSuffix(strings.Repeat(`{"ports":["53"],"keep":"all"},`, 33), ",") + `]`,
	} {
		if _, err := rulePolicy(t, invalid); err == nil {
			t.Error("无效规则通过校验", invalid[:min(len(invalid), 120)])
		}
	}
}

func TestLargestPolicyFitsTheTransportLimit(t *testing.T) {
	encrypted, dedup := 1<<20, 500
	policy := Policy{NetworkDomain: strings.Repeat("d", 64), Revision: MaxRevision, Mode: AlertOnly, PlainBytes: 64 << 20, EncryptedBytes: &encrypted, DedupMillis: &dedup, Rules: make([]Rule, maxRules)}
	for i := range 128 {
		prefix := netip.MustParsePrefix(fmt.Sprintf("2001:1db8:aaaa:bbbb:cccc:dddd:%x:ffff/128", 0x1000+i))
		policy.Protect, policy.Observe = append(policy.Protect, prefix), append(policy.Observe, prefix)
		rule := &policy.Rules[i%maxRules]
		rule.Networks, rule.Ports = append(rule.Networks, prefix), append(rule.Ports, fmt.Sprintf("%d-65535", 10000+i))
		rule.Protocols, rule.Keep, rule.Bytes = RuleProtocols, KeepPrefix, 64<<20
	}
	raw, err := json.Marshal(Change{ExpectedRevision: MaxRevision - 1, ExpectedSHA256: strings.Repeat("a", 64), Policy: policy})
	if err != nil || !policy.Valid() || len(raw) > MaxBytes || json.Unmarshal(raw, new(Change)) != nil {
		t.Fatal("达到各项上限的策略不能下发", len(raw), policy.Valid(), err)
	}
}

func TestRulesMatchInOrderAndSkipOnlyWhenCertain(t *testing.T) {
	policy, err := rulePolicy(t, `[
		{"networks":["192.0.2.0/28"],"protocols":["tls"],"keep":"prefix","bytes":4096},
		{"networks":["192.0.2.0/24"],"ports":["443","9000-9100"],"keep":"none"},
		{"protocols":["udp"],"keep":"metadata"},
		{"networks":["198.51.100.0/24"],"keep":"none"}]`)
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddrPort
	inside, edge, outside, blocked := address("192.0.2.1:50000"), address("192.0.2.200:50000"), address("203.0.113.9:443"), address("198.51.100.7:50000")
	for _, c := range []struct {
		name                string
		a, b                netip.AddrPort
		transport, protocol string
		rule                int
		skip                bool
	}{
		{"协议规则优先", inside, outside, "tcp", "tls", 0, false},
		{"前面的规则可能匹配时先写盘", inside, outside, "tcp", "unknown", 1, false},
		{"方向互换后仍匹配", outside, edge, "tcp", "tls", 1, true},
		{"端口区间上限", edge, address("203.0.113.9:9100"), "tcp", "unknown", 1, true},
		{"端口区间以外", edge, address("203.0.113.9:9101"), "tcp", "unknown", -1, false},
		{"传输协议", edge, address("203.0.113.9:53"), "udp", "unknown", 2, false},
		{"后面的不写盘规则需等封段判断", blocked, outside, "tcp", "http", 3, false},
	} {
		want := (*Rule)(nil)
		if c.rule >= 0 {
			want = &policy.Rules[c.rule]
		}
		if got := policy.Match(c.a, c.b, c.transport, c.protocol); got != want || policy.Skips(c.a, c.b) != c.skip {
			t.Error(c.name, got, policy.Skips(c.a, c.b))
		}
	}
	if !policy.SkipsAny() || (Policy{}).SkipsAny() {
		t.Fatal("没有正确识别抓包时丢弃的规则")
	}
	policy.Observe = []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")}
	if policy.Skips(outside, edge) {
		t.Fatal("观察名单内的会话在抓包时被丢弃")
	}
}

func TestRulesKeepEarlierDigestAndCompareByContent(t *testing.T) {
	plain, err := rulePolicy(t, `[]`)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(plain)
	if strings.Contains(string(raw), "rules") {
		t.Fatal("没有规则的策略改变了已有摘要", string(raw))
	}
	a, _ := rulePolicy(t, `[{"ports":["53"],"keep":"metadata"},{"ports":["80"],"keep":"all"}]`)
	b, _ := rulePolicy(t, `[{"ports":["53"],"keep":"metadata"},{"ports":["80"],"keep":"all"}]`)
	swapped, _ := rulePolicy(t, `[{"ports":["80"],"keep":"all"},{"ports":["53"],"keep":"metadata"}]`)
	if !a.Equal(b) || a.Equal(plain) || a.Equal(swapped) || a.Digest() == swapped.Digest() {
		t.Fatal("规则内容或顺序没有参与比较")
	}
}
