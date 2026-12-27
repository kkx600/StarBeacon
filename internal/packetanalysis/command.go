package packetanalysis

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// 本文件单独编译进解析器镜像，只使用标准库，不引用包内其他文件。
const (
	EngineVersion   = "4.6.9"
	EvidencePath    = "/evidence/input.pcapng"
	EvidenceKeyPath = "/evidence/session.keys"
	MaxInputBytes   = 2 << 30
	MaxFilterSize   = 8192

	MaxTLSKeyBytes       = 64 << 10
	MaxTLSCaptureBytes   = 16 << 20
	MaxNativeFileBytes   = 100 << 20
	decryptionFilter     = "(tls || quic) && (http || http2 || http3)"
	summaryListSeparator = ","
)

var ErrDisplayFilter = errors.New("显示过滤器格式或长度无效")

// NativeArguments 只用冻结的可寻址文件，关闭名称解析并执行两遍离线分析。
func NativeArguments(filter string) ([]string, error) {
	return nativeArguments(filter, "pdml")
}

// summaryFields 是报文摘要需要的字段，顺序与 parseSummary 一致。
var summaryFields = []string{
	"frame.number", "frame.time_epoch", "frame.len", "frame.cap_len", "frame.protocols",
	"ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "sctp.srcport", "sctp.dstport",
	"ip.fragment", "ipv6.fragment", "tcp.segment",
}

// NativeSummaryArguments 只输出摘要字段，速度约为完整协议树的十倍以上，用于协议树预算用完后的报文。
func NativeSummaryArguments(filter string, after uint32) ([]string, error) {
	if _, err := NativeArguments(filter); err != nil {
		return nil, err
	}
	rest := "frame.number > " + strconv.FormatUint(uint64(after), 10)
	if filter = strings.TrimSpace(filter); filter != "" {
		rest += " && (" + filter + ")"
	}
	args := []string{"-n", "-2", "-r", EvidencePath, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=" + summaryListSeparator}
	for _, field := range summaryFields {
		args = append(args, "-e", field)
	}
	return append(args, "--display-filter="+rest), nil
}

// NativeDecryptionArguments 固定输入、字段范围及密钥文件，禁止从用户输入追加解析器选项。
func NativeDecryptionArguments(authorized bool) []string {
	args, _ := NativeArguments(decryptionFilter)
	if authorized {
		args = append(args, "-o", "tls.keylog_file:"+EvidenceKeyPath)
	}
	return args
}

func nativeArguments(filter, format string) ([]string, error) {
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
	args := []string{"-n", "-2", "-r", EvidencePath, "-T", format}
	if filter = strings.TrimSpace(filter); filter != "" {
		args = append(args, "--display-filter="+filter)
	}
	return args, nil
}
