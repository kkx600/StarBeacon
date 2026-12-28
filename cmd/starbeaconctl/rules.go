package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kkx600/StarBeacon/internal/rulegen"
	"github.com/kkx600/StarBeacon/internal/rulepack"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/upgrade"
)

const rulesUsage = `用法:
  starbeaconctl rules pack --rules 规则集 --version 版本 --key 发布私钥 --output 文件 [--name 名称] [--notice 许可说明文件] [--exclude SID 范围]
  starbeaconctl rules inspect --file 文件 --public-key 发布公钥|--key 发布私钥
  starbeaconctl rules content-key --key 发布私钥`

// Snort 旧规则采用 GPLv2，分发时必须提供原文，不能放进加密的内置规则。后两段是 Emerging Threats 重新编号后的同一批规则。
const copyleftRules = "1-3464,100000000-100000908,2100000-2103999"

// rules 供发布者制作平台内置规则文件。规则原文加密保存，命令只输出名称、版本和数量。
func rules(arguments []string, out io.Writer) error {
	if len(arguments) == 0 {
		return errors.New(rulesUsage)
	}
	flags := flag.NewFlagSet("rules "+arguments[0], flag.ContinueOnError)
	source := flags.String("rules", "", ".rules 或 .tar.gz 规则集")
	version := flags.String("version", "", "内置规则版本，例如 2026.12.29")
	name := flags.String("name", "平台内置规则", "显示名称")
	notice := flags.String("notice", "", "规则来源与许可说明文件")
	exclude := flags.String("exclude", copyleftRules, "不放入内置规则的 SID 范围，默认剔除 GPL 许可的规则")
	key := flags.String("key", "", "发布私钥文件")
	public := flags.String("public-key", "", "发布公钥文件")
	file := flags.String("file", "", "内置规则文件")
	output := flags.String("output", "", "输出文件")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	switch arguments[0] {
	case "content-key":
		private, err := upgrade.LoadPrivateKey(*key)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, rulepack.ContentKey(private))
		return err
	case "inspect":
		var trusted ed25519.PublicKey
		private, err := upgrade.LoadPrivateKey(*key)
		if err == nil {
			trusted = private.Public().(ed25519.PublicKey)
		} else if trusted, err = upgrade.LoadPublicKey(*public); err != nil {
			return err
		}
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		header, _, err := rulepack.Read(data, trusted)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s %s：%d 条，发布于 %s，签名核对通过\n", header.Name, header.Version, header.Rules, header.ReleasedAt.Format(time.RFC3339))
		return err
	case "pack":
		return packRules(*source, *version, *name, *notice, *exclude, *key, *output, out)
	}
	return errors.New(rulesUsage)
}

func packRules(source, version, name, notice, exclude, key, output string, out io.Writer) error {
	if source == "" || version == "" || key == "" || output == "" {
		return errors.New(rulesUsage)
	}
	private, err := upgrade.LoadPrivateKey(key)
	if err != nil {
		return err
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	report, err := store.ReadRuleImport(filepath.Base(source), input)
	if err != nil {
		return err
	}
	text, excluded, err := excludeRules(report.Text, exclude)
	if err != nil {
		return err
	}
	if err := store.ValidateRules(text); err != nil {
		return err
	}
	var license []byte
	if notice != "" {
		if license, err = os.ReadFile(notice); err != nil {
			return err
		}
	}
	data, err := rulepack.Build(rulepack.Header{Name: name, Version: version, ReleasedAt: time.Now(), Notice: string(license)}, text, private)
	if err != nil {
		return err
	}
	if err := os.WriteFile(output, data, 0o644); err != nil {
		return err
	}
	header, _, err := rulepack.Read(data, private.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	skipped := 0
	for _, count := range report.Skipped {
		skipped += count
	}
	_, err = fmt.Fprintf(out, "已生成 %s：%s %s，%d 条，略过不适用的 %d 条，按许可剔除 %d 条\n", output, header.Name, header.Version, header.Rules, skipped, excluded)
	return err
}

// excludeRules 去掉编号在给定范围内的规则，返回剩余内容和去掉的数量。
func excludeRules(text, ranges string) (string, int, error) {
	var spans [][2]uint64
	for part := range strings.SplitSeq(ranges, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		first, last, found := strings.Cut(part, "-")
		if !found {
			last = first
		}
		from, err := strconv.ParseUint(strings.TrimSpace(first), 10, 32)
		until, lastErr := strconv.ParseUint(strings.TrimSpace(last), 10, 32)
		if err != nil || lastErr != nil || until < from {
			return "", 0, fmt.Errorf("SID 范围无效：%s", part)
		}
		spans = append(spans, [2]uint64{from, until})
	}
	entries, err := rulegen.Catalog(text)
	if err != nil {
		return "", 0, err
	}
	var kept strings.Builder
	excluded := 0
	for _, entry := range entries {
		sid := uint64(entry.SID)
		if slices.ContainsFunc(spans, func(span [2]uint64) bool { return sid >= span[0] && sid <= span[1] }) {
			excluded++
			continue
		}
		kept.WriteString(entry.Text + "\n")
	}
	return kept.String(), excluded, nil
}
