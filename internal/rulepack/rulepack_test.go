package rulepack

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kkx600/StarBeacon/internal/control"
)

const rule = `alert tcp any any -> any any (msg:"内置规则"; content:"secret-marker"; sid:2000001; rev:1;)` + "\n"

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func TestPackHidesTextAndVerifiesPublisher(t *testing.T) {
	public, private := keys(t)
	text := strings.Repeat(rule, 200)
	data, err := Build(Header{Name: "平台内置规则", Version: "2026.12.29", ReleasedAt: time.Now(), Notice: "来源说明"}, text, private)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("secret-marker")) || len(data) > len(text)/10 {
		t.Fatal("文件包含原文或没有压缩", len(data))
	}
	header, got, err := open(data, public, ContentKey(private))
	if err != nil || got != text || header.Rules != 200 || header.SHA256 != control.Digest([]byte(text)) || header.Notice != "来源说明" {
		t.Fatal("没有还原原文", header, err)
	}
	// 其他构建没有正文密钥，只能看到说明。
	if header, got, err := Open(data, public); !errors.Is(err, ErrKey) || got != "" || header.Version != "2026.12.29" {
		t.Error("没有密钥仍取得原文", err)
	}
	other, _ := keys(t)
	if _, _, err := Read(data, other); !errors.Is(err, ErrSource) {
		t.Error("接受了其他发布者", err)
	}
	for name, change := range map[string]func([]byte) []byte{
		"说明被改":  func(v []byte) []byte { return bytes.Replace(v, []byte("2026.12.29"), []byte("2027.12.29"), 1) },
		"正文被改":  func(v []byte) []byte { v[len(v)-1] ^= 1; return v },
		"内容截断":  func(v []byte) []byte { return v[:len(v)-20] },
		"不是规则包": func([]byte) []byte { return []byte("PK\x03\x04") },
	} {
		if _, _, err := open(change(bytes.Clone(data)), public, ContentKey(private)); err == nil {
			t.Error("接受了损坏的文件：", name)
		}
	}
	if _, second := keys(t); ContentKey(private) == ContentKey(second) || len(ContentKey(private)) != 64 {
		t.Error("正文密钥没有随发布者变化")
	}
}

func TestPackRejectsIncompleteDescription(t *testing.T) {
	_, private := keys(t)
	for name, input := range map[string]struct {
		header Header
		text   string
		key    ed25519.PrivateKey
	}{
		"没有版本": {Header{Name: "a", ReleasedAt: time.Now()}, rule, private},
		"没有规则": {Header{Name: "a", Version: "1", ReleasedAt: time.Now()}, "# 说明\n", private},
		"没有时间": {Header{Name: "a", Version: "1"}, rule, private},
		"没有私钥": {Header{Name: "a", Version: "1", ReleasedAt: time.Now()}, rule, nil},
	} {
		if _, err := Build(input.header, input.text, input.key); err == nil {
			t.Error("生成了不完整的文件：", name)
		}
	}
	if _, err := Expand([]byte("不是压缩数据")); err == nil {
		t.Error("接受了无效的压缩数据")
	}
	body, err := Compress(strings.Repeat("0", control.MaxRuleText+1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Expand(body); err == nil {
		t.Error("接受了超出上限的内容")
	}
}
