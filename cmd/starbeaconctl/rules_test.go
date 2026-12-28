package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kkx600/StarBeacon/internal/upgrade"
)

func TestRulesPackLeavesOutCopyleftRulesAndText(t *testing.T) {
	directory := t.TempDir()
	at := func(name string) string { return filepath.Join(directory, name) }
	if err := upgrade.Main(t.Context(), []string{"keys", "--dir", directory}, new(bytes.Buffer), upgrade.Collector{}); err != nil {
		t.Fatal(err)
	}
	const source = `alert tcp any any -> any any (msg:"ET 夹具"; content:"secret-a"; sid:2000001; rev:1;)
alert tcp any any -> any any (msg:"GPL 夹具"; content:"secret-b"; sid:2100001; rev:1;)
drop tcp any any -> any any (msg:"不适用"; sid:2000003; rev:1;)
`
	for name, content := range map[string]string{"open.rules": source, "NOTICE": "版权声明"} {
		if err := os.WriteFile(at(name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	run := func(arguments ...string) error {
		out.Reset()
		return rules(arguments, &out)
	}
	pack := []string{"pack", "--rules", at("open.rules"), "--version", "2026.12.29", "--key", at("release.key"), "--output", at("a.sbrules"), "--notice", at("NOTICE")}
	if err := run(pack...); err != nil || !strings.Contains(out.String(), "1 条，略过不适用的 1 条，按许可剔除 1 条") {
		t.Fatal(out.String(), err)
	}
	data, err := os.ReadFile(at("a.sbrules"))
	if err != nil || bytes.Contains(data, []byte("secret")) || !bytes.Contains(data, []byte("版权声明")) {
		t.Fatal("文件内容不正确", err)
	}
	for _, key := range [][]string{{"--public-key", at("release.pub")}, {"--key", at("release.key")}} {
		if err := run(append([]string{"inspect", "--file", at("a.sbrules")}, key...)...); err != nil || !strings.Contains(out.String(), "2026.12.29：1 条") {
			t.Error(out.String(), err)
		}
	}
	if err := run("content-key", "--key", at("release.key")); err != nil || len(strings.TrimSpace(out.String())) != 64 {
		t.Error("正文密钥无效", err)
	}
	for name, arguments := range map[string][]string{
		"没有参数": nil, "未知操作": {"other"}, "缺少版本": {"pack", "--rules", at("open.rules")}, "范围无效": append(pack, "--exclude", "9-1"), "剔除后没有规则": append(pack, "--exclude", "1-4000000000"),
		"没有私钥": {"content-key", "--key", at("missing")}, "没有公钥": {"inspect", "--file", at("a.sbrules")}, "规则文件不存在": {"pack", "--rules", at("missing.rules"), "--version", "1", "--key", at("release.key"), "--output", at("b")},
	} {
		if err := run(arguments...); err == nil {
			t.Error("没有拒绝：", name)
		}
	}
}
