package store

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/rulegen"
)

// 归档可以带说明和映射文件，解压总量另设上限，防止压缩炸弹。
const maxRuleArchive = 4 * control.MaxRuleText

var ErrRuleImport = errors.New("请选择 .rules 文件或包含 .rules 文件的 .tar.gz，解压后的有效规则不超过 64 MiB")

// RuleImport 汇总导入结果。社区规则集常带少量不适用的规则，逐条略过并说明原因，不拒绝整份文件。
type RuleImport struct {
	Text     string         `json:"-"`
	Rules    int            `json:"rules"`
	Disabled int            `json:"disabled"`
	Skipped  map[string]int `json:"skipped"`

	seen map[uint32]bool
	text strings.Builder
}

func ReadRuleImport(filename string, source io.Reader) (*RuleImport, error) {
	out := &RuleImport{Skipped: map[string]int{}, seen: map[uint32]bool{}}
	name := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(name, ".rules"):
		if err := out.add(source); err != nil {
			return nil, err
		}
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"):
		compressed, err := gzip.NewReader(source)
		if err != nil {
			return nil, ErrRuleImport
		}
		defer compressed.Close()
		archive := tar.NewReader(io.LimitReader(compressed, maxRuleArchive))
		for {
			header, err := archive.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, ErrRuleImport
			}
			if header.Typeflag != tar.TypeReg || !strings.HasSuffix(strings.ToLower(header.Name), ".rules") {
				continue
			}
			if err := out.add(archive); err != nil {
				return nil, err
			}
		}
	default:
		return nil, ErrRuleImport
	}
	if out.Rules == 0 {
		return nil, ErrRuleImport
	}
	out.Text = out.text.String()
	return out, nil
}

func (r *RuleImport) add(source io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(source, maxRuleArchive+1))
	if err != nil || len(raw) > maxRuleArchive || !utf8.Valid(raw) {
		return ErrRuleImport
	}
	rule := ""
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		// 反斜杠续行合并成单行，平台只保存单行规则。
		if part, more := strings.CutSuffix(line, "\\"); more {
			// 单条规则不会这样长，限制拼接长度避免异常文件反复复制。
			if rule += part; len(rule) > 64<<10 {
				return ErrRuleImport
			}
			continue
		}
		line, rule = strings.TrimSpace(rule+line), ""
		if line == "" {
			continue
		}
		if text, comment := strings.CutPrefix(line, "#"); comment {
			if strings.HasPrefix(strings.TrimSpace(text), "alert ") {
				r.Disabled++
			}
			continue
		}
		if err := r.keep(line); err != nil {
			return err
		}
	}
	return nil
}

func (r *RuleImport) keep(line string) error {
	reason := ""
	sids, err := rulegen.RuleSIDs(line)
	switch {
	case !strings.HasPrefix(line, "alert ") && !strings.HasPrefix(line, "alert\t"):
		reason = "action"
	case forbiddenRuleOptions.MatchString(line):
		reason = "capability"
	case err != nil || len(sids) != 1 || ValidateRules(line) != nil:
		reason = "syntax"
	case r.seen[sids[0]]:
		reason = "duplicate"
	}
	if reason != "" {
		r.Skipped[reason]++
		return nil
	}
	if r.text.Len()+len(line)+1 > control.MaxRuleText {
		return ErrRuleImport
	}
	r.seen[sids[0]] = true
	r.Rules++
	r.text.WriteString(line)
	r.text.WriteByte('\n')
	return nil
}
