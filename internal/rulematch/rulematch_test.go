package rulematch

import (
	"bytes"
	"strings"
	"testing"
)

func locate(t *testing.T, rule string, payload, packet []byte) []Condition {
	t.Helper()
	parsed, ok := Parse(rule)
	if !ok {
		t.Fatal("规则没有解析", rule)
	}
	return parsed.Locate(Evidence{Payload: payload, Packet: packet, Source: "203.0.113.7", Destination: "192.0.2.10"})
}

func text(data []byte, c Condition) string {
	if len(c.Ranges) == 0 {
		return ""
	}
	return string(data[c.Ranges[0].Offset : c.Ranges[0].Offset+c.Ranges[0].Length])
}

var request = []byte("POST /login?next=/a HTTP/1.1\r\nHost: Example.COM\r\npw: secret\r\nUser-Agent: Go-http-client/2.0\r\nContent-Length: 9\r\n\r\nuser=root")

func TestLocateRestrictsHTTPConditionsToTheirPart(t *testing.T) {
	got := locate(t, `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"a\; b"; flow:established,to_server; http.method; content:"POST"; http.header; content:!".etrade.com|3a|443|0d 0a|"; http.header_names; content:"pw|0d 0a|"; nocase; http.user_agent; content:"go-http-client/"; nocase; startswith; classtype:bad-unknown; sid:1; rev:2; metadata:confidence High, updated_at 2024_03_12;)`, request, nil)
	if len(got) != 4 || text(request, got[0]) != "POST" || !got[1].Negated || len(got[1].Ranges) != 0 || text(request, got[2]) != "pw:" || text(request, got[3]) != "Go-http-client/" {
		t.Fatalf("位置不正确 %+v", got)
	}
	rule, _ := Parse(`alert http any any -> any any (msg:"x"; flow:to_server; sid:1; metadata:confidence High, updated_at 2024_03_12;)`)
	if rule.Confidence != "High" || rule.UpdatedAt != "2024-03-12" || len(rule.Limits) != 1 || rule.Limits[0].Value != "to_server" {
		t.Errorf("说明信息不正确 %+v", rule)
	}
	// 主机名在引擎里是小写，正文同名内容不算命中。
	got = locate(t, `alert http any any -> any any (http.host; content:"example.com"; http.request_body; content:"root"; content:"POST"; sid:2;)`, request, nil)
	if text(request, got[0]) != "Example.COM" || text(request, got[1]) != "root" || len(got[2].Ranges) != 0 || Hits(got) != 2 {
		t.Errorf("缓冲区范围不正确 %+v", got)
	}
	// 旧式写法把缓冲区放在内容之后。
	got = locate(t, `alert http any any -> any any (content:"/login"; http_uri; uricontent:"next"; sid:2;)`, request, nil)
	if text(request, got[0]) != "/login" || got[0].Buffer != "http.uri" || text(request, got[1]) != "next" {
		t.Errorf("旧式缓冲区不正确 %+v", got)
	}
	response := []byte("HTTP/1.1 404 Not Found\r\nServer: nginx\r\n\r\nmissing")
	got = locate(t, `alert http any any -> any any (http.stat_code; content:"404"; http.stat_msg; content:"Found"; http.server; content:"nginx"; file.data; content:"missing"; sid:2;)`, response, nil)
	for i, want := range []string{"404", "Found", "nginx", "missing"} {
		if text(response, got[i]) != want {
			t.Errorf("响应位置不正确 %q", text(response, got[i]))
		}
	}
}

func TestLocateFollowsRelativePositionsAndEncodings(t *testing.T) {
	payload := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 1}
	got := locate(t, `alert udp $HOME_NET any -> $EXTERNAL_NET any (content:"|00 01|"; depth:2; content:"|21 12 a4 42|"; fast_pattern; distance:2; within:4; content:"|00 01|"; distance:0; sid:3;)`, payload, nil)
	for i, offset := range []int{0, 4, 8} {
		if len(got[i].Ranges) != 1 || got[i].Ranges[0].Offset != offset {
			t.Errorf("第 %d 个条件位置不正确 %+v", i, got[i])
		}
	}
	var plain []byte
	for _, b := range contentBytes(`a|3a 20|\"\|b`) {
		plain = append(plain, byte(b))
	}
	if string(plain) != `a: "|b` {
		t.Errorf("内容写法转换不正确 %q", plain)
	}
	dns := []byte("\x00\x01\x05files\x08myqcloud\x03com\x00")
	got = locate(t, `alert dns any any -> any any (dns.query; dotprefix; content:".myqcloud.com"; nocase; endswith; sid:4;)`, dns, nil)
	if text(dns, got[0]) != "\x08myqcloud\x03com" {
		t.Errorf("域名位置不正确 %q", text(dns, got[0]))
	}
	hello := []byte("\x16\x03\x01myqcloud.com\x00")
	got = locate(t, `alert tls any any -> any any (tls.sni; dotprefix; content:".myqcloud.com"; sid:5;)`, hello, nil)
	if text(hello, got[0]) != "myqcloud.com" {
		t.Errorf("没有前置点的域名位置不正确 %q", text(hello, got[0]))
	}
	if got = locate(t, `alert tcp any any -> any any (content:"a"; sid:5;)`, bytes.Repeat([]byte("a"), 100), nil); len(got[0].Ranges) != 1 {
		t.Error("按规则限定找到时只标记第一处")
	}
}

func TestLocatePatternsUseRawBytes(t *testing.T) {
	got := locate(t, `alert http any any -> any any (pcre:"/USER=\w+/Pi"; pcre:"/(?<=x)y/"; pcre:"坏的写法"; sid:7;)`, request, nil)
	if text(request, got[0]) != "user=root" || len(got[1].Ranges) != 0 || len(got[2].Ranges) != 0 {
		t.Errorf("表达式位置不正确 %+v", got)
	}
	payload := []byte("\xff\xfeA\xe4\xb8\xadB\xff\xfeC")
	got = locate(t, `alert tcp any any -> any any (pcre:"/\xff\xfe[A-Z]/"; sid:7;)`, payload, nil)
	if len(got[0].Ranges) != 2 || got[0].Ranges[0] != (Range{0, 3}) || got[0].Ranges[1] != (Range{7, 3}) {
		t.Errorf("原始字节位置不正确 %+v", got[0].Ranges)
	}
}

func TestLocateMarksHeadersOfThePacket(t *testing.T) {
	// 以太网、IPv4、TCP SYN。
	packet := append(bytes.Repeat([]byte{1}, 12), 8, 0, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 203, 0, 113, 7, 192, 0, 2, 10, 0x1f, 0x90, 0x15, 0x38, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0)
	got := locate(t, `alert tcp [198.51.100.0/24, 203.0.113.0/25] any -> $HOME_NET 5432 (flow:to_server; flags:S; threshold: type limit, count 5; sid:6;)`, nil, packet)
	if len(got) != 3 || got[0].Matched != "203.0.113.0/25" || got[0].Ranges[0] != (Range{26, 4}) || got[1].Text != "5432" || got[1].Ranges[0] != (Range{36, 2}) || packet[got[2].Ranges[0].Offset] != 2 {
		t.Fatalf("包头位置不正确 %+v", got)
	}
	// 双向规则的名单可能对应告警的另一侧。
	got = locate(t, `alert ip 192.0.2.10 any <> any any (sid:6;)`, nil, packet)
	if got[0].Buffer != "destination" || got[0].Ranges[0] != (Range{30, 4}) {
		t.Errorf("双向规则的方向不正确 %+v", got)
	}
	got = locate(t, `alert ip [2001:db8::/32] any -> any any (sid:6;)`, nil, nil)
	if got[0].Matched != "" || len(got[0].Ranges) != 0 {
		t.Errorf("不在名单中的地址被标记 %+v", got)
	}
	if got = locate(t, `alert tcp any any -> any any (flags:S; content:"x"; sid:6;)`, nil, []byte{1, 2, 3}); len(got[0].Ranges)+len(got[1].Ranges) != 0 {
		t.Error("无法解析的数据包被标记")
	}
}

func TestParseRejectsBrokenRules(t *testing.T) {
	for _, value := range []string{"", "不是规则", "alert tcp any any -> any (sid:1;)", `alert tcp any any -> any any (content:"a`} {
		if _, ok := Parse(value); ok {
			t.Error("接受了无效规则", value)
		}
	}
	if rule, ok := Parse(`alert tcp any any -> any any (nocase; http_uri; depth:x; content:未加引号; sid:1;)`); !ok || len(rule.Locate(Evidence{Payload: []byte("x")})) != 0 {
		t.Error("没有内容的修饰符应当忽略")
	}
	if strings.Contains(network("$HOME_NET", "203.0.113.7")+network("any", "地址"), ".") {
		t.Error("变量不应参与匹配")
	}
}
