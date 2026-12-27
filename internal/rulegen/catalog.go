package rulegen

import "strings"

// Entry 是规则包中一条规则的展示字段。Severity 与 UpdatedAt 取自规则作者写入的元数据，可能缺失。
type Entry struct {
	SID       uint32 `json:"sid"`
	Revision  uint32 `json:"revision"`
	Message   string `json:"message"`
	Protocol  string `json:"protocol"`
	ClassType string `json:"classtype,omitempty"`
	Severity  string `json:"severity,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	Text      string `json:"text"`
}

// Catalog 解析规则包中启用的规则，顺序与正文一致。
func Catalog(text string) ([]Entry, error) {
	var out []Entry
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		options, err := OrderedRuleOptions(line)
		if err != nil {
			return nil, err
		}
		entry := Entry{Text: line}
		if head := strings.Fields(line[:strings.IndexByte(line, '(')]); len(head) > 1 {
			entry.Protocol = strings.ToLower(head[1])
		}
		for _, option := range options {
			switch option.Key {
			case "sid":
				entry.SID, _ = ruleNumber([]string{option.Value})
			case "rev":
				entry.Revision, _ = ruleNumber([]string{option.Value})
			case "msg":
				entry.Message = unquote(option.Value)
			case "classtype":
				entry.ClassType = option.Value
			case "metadata":
				for field := range strings.SplitSeq(option.Value, ",") {
					key, value, _ := strings.Cut(strings.TrimSpace(field), " ")
					switch key {
					case "signature_severity":
						entry.Severity = strings.TrimSpace(value)
					case "updated_at":
						entry.UpdatedAt = strings.ReplaceAll(strings.TrimSpace(value), "_", "-")
					}
				}
			}
		}
		if entry.SID == 0 {
			return nil, ErrOutput
		}
		out = append(out, entry)
	}
	return out, nil
}

var ruleEscapes = strings.NewReplacer(`\"`, `"`, `\;`, `;`, `\\`, `\`)

func unquote(value string) string {
	if len(value) > 1 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	return ruleEscapes.Replace(value)
}
