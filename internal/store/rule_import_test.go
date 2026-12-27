package store

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
)

func ruleArchive(t *testing.T, files map[string]string) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	compressed := gzip.NewWriter(&out)
	archive := tar.NewWriter(compressed)
	for name, text := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(text)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestRuleImportSkipsUnsuitableRulesWithReasons(t *testing.T) {
	const text = `# 说明
alert http any any -> any any (msg:"one"; pcre:"/^["']?post/Ri"; sid:2000001; rev:1;)
#alert tcp any any -> any any (msg:"停用"; sid:2000002; rev:1;)
alert tcp any any -> any any (msg:"续行"; \
  content:"value"; sid:2000003; rev:1;)
drop tcp any any -> any any (msg:"动作"; sid:2000004; rev:1;)
alert tcp any any -> any any (msg:"能力"; dataset:isset,known; sid:2000005; rev:1;)
alert tcp any any -> any any (msg:"缺少编号"; rev:1;)
alert tcp any any -> any any (msg:"重复"; sid:2000001; rev:2;)
`
	out, err := ReadRuleImport("community.rules", strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if out.Rules != 2 || out.Disabled != 1 || out.Skipped["action"] != 1 || out.Skipped["capability"] != 1 || out.Skipped["syntax"] != 1 || out.Skipped["duplicate"] != 1 {
		t.Fatal("导入统计不符", out.Rules, out.Disabled, out.Skipped)
	}
	if ValidateRules(out.Text) != nil || strings.Count(out.Text, "\n") != 2 || strings.Contains(out.Text, "\\\n") {
		t.Fatal("导入后的规则不能直接保存", out.Text)
	}
	archive := ruleArchive(t, map[string]string{"rules/a.rules": text, "rules/LICENSE": "license", "rules/sid-msg.map": "1 || x"})
	packed, err := ReadRuleImport("emerging.rules.TAR.GZ", archive)
	if err != nil || packed.Text != out.Text {
		t.Fatal("归档与单文件的导入结果不同", err)
	}
}

func TestRuleImportRejectsUnusableFiles(t *testing.T) {
	for name, source := range map[string]struct {
		filename string
		data     string
	}{
		"不支持的格式": {"rules.zip", "PK"},
		"损坏的归档":  {"rules.tar.gz", "not gzip"},
		"没有规则":   {"empty.rules", "# 只有说明\n"},
		"编码无效":   {"binary.rules", "alert \xff"},
		"续行过长":   {"endless.rules", strings.Repeat("a\\\n", 1<<20)},
		"归档无规则":  {"notes.tgz", ruleArchive(t, map[string]string{"README": "text"}).String()},
	} {
		if _, err := ReadRuleImport(source.filename, strings.NewReader(source.data)); !errors.Is(err, ErrRuleImport) {
			t.Fatal("接受了不可用的规则文件", name, err)
		}
	}
}
