package packetanalysis

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	EngineVersion = "4.6.9"
	EvidencePath  = "/evidence/input.pcapng"
	MaxInputBytes = 2 << 30
	MaxFilterSize = 8192
)

var ErrDisplayFilter = errors.New("显示过滤器格式或长度无效")

// NativeArguments 只用冻结的可寻址文件，关闭名称解析并执行两遍离线分析。
func NativeArguments(filter string) ([]string, error) {
	if len(filter) > MaxFilterSize || !utf8.ValidString(filter) || strings.ContainsAny(filter, "\x00\r") {
		return nil, ErrDisplayFilter
	}
	quoted, escaped := false, false
	for _, c := range filter {
		switch {
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case c == '$' && !quoted:
			// 固定的离线配置不执行宏展开。
			return nil, ErrDisplayFilter
		}
	}
	if quoted {
		return nil, ErrDisplayFilter
	}
	args := []string{"-n", "-2", "-r", EvidencePath, "-T", "pdml"}
	if filter = strings.TrimSpace(filter); filter != "" {
		args = append(args, "--display-filter="+filter)
	}
	return args, nil
}
