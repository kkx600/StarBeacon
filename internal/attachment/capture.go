package attachment

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kkx600/StarBeacon/internal/replay"
)

func isCapture(data []byte) bool {
	if len(data) < 24 {
		return false
	}
	for _, magic := range [][]byte{{0x0a, 0x0d, 0x0d, 0x0a}, {0xd4, 0xc3, 0xb2, 0xa1}, {0xa1, 0xb2, 0xc3, 0xd4}, {0x4d, 0x3c, 0xb2, 0xa1}, {0xa1, 0xb2, 0x3c, 0x4d}} {
		if bytes.HasPrefix(data, magic) {
			return true
		}
	}
	return false
}

// readCapture 把流量文件整理成会话清单和各方向开头的载荷，模型看不到原始文件。
func readCapture(ctx context.Context, data []byte) (File, error) {
	file, err := os.CreateTemp("", "sb-attachment-*.pcap")
	if err != nil {
		return File{}, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return File{}, err
	}
	metadata, flows, total, err := replay.Conversations(ctx, file.Name())
	if err != nil {
		return File{}, ErrBroken
	}
	var out strings.Builder
	fmt.Fprintf(&out, "PCAP 摘要：共 %d 个报文，%d 个会话", metadata.Packets, total)
	if metadata.First != nil && metadata.Last != nil {
		fmt.Fprintf(&out, "，捕获时间 %s 至 %s", metadata.First.UTC().Format(time.RFC3339), metadata.Last.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&out, "。以下按流量列出前 %d 个会话，载荷只含每个方向的开头部分，未解密。\n", len(flows))
	for i, flow := range flows {
		fmt.Fprintf(&out, "\n### 会话 %d：%s %s → %s，%d 个报文，%d 字节\n", i+1, strings.ToUpper(flow.Protocol), flow.Client, flow.Server, flow.Packets, flow.Bytes)
		for _, side := range []struct {
			name string
			data []byte
		}{{"客户端发送", flow.Request}, {"服务端返回", flow.Response}} {
			if len(side.data) > 0 {
				out.WriteString(side.name + "：\n" + Payload(side.data) + "\n")
			}
		}
	}
	return textFile("application/vnd.tcpdump.pcap", out.String())
}

// Payload 以可读文本展示载荷，二进制内容给出十六进制开头。
func Payload(data []byte) string {
	text, readable := string(data), 0
	if utf8.ValidString(strings.TrimRight(text, "\x80\xff")) {
		for _, r := range text {
			if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
				readable++
			}
		}
	}
	if readable*10 >= utf8.RuneCountInString(text)*9 {
		return text
	}
	return fmt.Sprintf("（二进制）% x", data[:min(len(data), 128)])
}
