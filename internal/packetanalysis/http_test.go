package packetanalysis

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func packed(t *testing.T, name, text string) string {
	t.Helper()
	var out bytes.Buffer
	var writer io.WriteCloser
	var err error
	switch name {
	case "gzip":
		writer = gzip.NewWriter(&out)
	case "zlib":
		writer = zlib.NewWriter(&out)
	case "flate":
		writer, err = flate.NewWriter(&out, flate.BestSpeed)
	case "br":
		writer = brotli.NewWriter(&out)
	case "zstd":
		writer, err = zstd.NewWriter(&out)
	}
	if err == nil {
		_, err = io.WriteString(writer, text)
	}
	if err == nil {
		err = writer.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// talk 用 “>” 表示客户端、“<” 表示服务端，包序号按出现顺序递增。
func talk(parts ...string) BrowseFollow {
	out := BrowseFollow{Client: BrowseEndpoint{Address: "a"}, Server: BrowseEndpoint{Address: "b"}}
	for i, part := range parts {
		out.Segments = append(out.Segments, BrowseSegment{Number: i + 1, Server: part[0] == '<', Bytes: []byte(part[1:])})
	}
	return out
}

func describe(follow BrowseFollow) string {
	var out strings.Builder
	for _, segment := range follow.Segments {
		side := "客户端"
		if segment.Server {
			side = "服务端"
		}
		if segment.HTTP == nil {
			fmt.Fprintf(&out, "%d %s 片段 %q\n", segment.Number, side, segment.Bytes)
			continue
		}
		line, _, _ := strings.Cut(string(segment.Bytes[:segment.HTTP.Head]), "\r\n")
		fmt.Fprintf(&out, "%d %s %s | %s %q", segment.Number, side, line, segment.HTTP.Body, segment.Bytes[segment.HTTP.Head:])
		if segment.HTTP.Request != "" {
			out.WriteString(" ← " + segment.HTTP.Request)
		}
		out.WriteString("\n")
	}
	return out.String()
}

func TestHTTPMessagesSplitRequestsAndResponses(t *testing.T) {
	gap := func(size int) string { return fmt.Sprintf("[%d bytes missing in capture file]\x00", size) }
	const ok = "HTTP/1.1 200 OK\r\n"
	squeezed := packed(t, "gzip", strings.Repeat("压缩内容", 400))
	cases := []struct {
		name  string
		input BrowseFollow
		want  []string
	}{
		{"连续请求逐条拆开，响应按顺序对应", talk(">GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n", "<"+ok+"Content-Length: 1\r\n\r\n1"+ok+"Content-Length: 1\r\n\r\n2"), []string{
			`1 客户端 GET /a HTTP/1.1 | none ""`, `1 客户端 GET /b HTTP/1.1 | none ""`,
			`2 服务端 HTTP/1.1 200 OK | complete "1" ← GET /a`, `2 服务端 HTTP/1.1 200 OK | complete "2" ← GET /b`}},
		{"正文跨多个数据包", talk(">POST /up HTTP/1.1\r\nContent-Length: 6\r\n\r\nab", ">cd", ">ef", "<HTTP/1.1 204 No Content\r\n\r\n"), []string{
			`1 客户端 POST /up HTTP/1.1 | complete "abcdef"`, `4 服务端 HTTP/1.1 204 No Content | none "" ← POST /up`}},
		{"去除分块和附加头部", talk(">GET / HTTP/1.1\r\n\r\n", "<"+ok+"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=1\r\nde\r\n0\r\nX-Sum: 1\r\n\r\n"+ok+"Content-Length: 0\r\n\r\n"), []string{
			`1 客户端 GET / HTTP/1.1 | none ""`, `2 服务端 HTTP/1.1 200 OK | complete "abcde" ← GET /`, `2 服务端 HTTP/1.1 200 OK | none ""`}},
		{"响应没有抓全时保留头部和已有正文", talk(">GET / HTTP/1.1\r\n\r\n", "<"+ok+"Content-Length: 100\r\n\r\nhello"), []string{
			`1 客户端 GET / HTTP/1.1 | none ""`, `2 服务端 HTTP/1.1 200 OK | partial "hello" ← GET /`}},
		{"只抓到头部", talk("<" + ok + "Content-Length: 100\r\n\r\n"), []string{`1 服务端 HTTP/1.1 200 OK | missing ""`}},
		{"漏抓的部分计入长度，后一条报文不受影响", talk("<"+ok+"Content-Length: 10\r\n\r\nabc", "<"+gap(4), "<xyz"+ok+"Content-Length: 1\r\n\r\n1"), []string{
			`1 服务端 HTTP/1.1 200 OK | partial "abcxyz"`, `3 服务端 HTTP/1.1 200 OK | complete "1"`}},
		{"漏抓越过报文结尾时从下一条重新开始", talk(">GET /a HTTP/1.1\r\n\r\n", ">GET /b HTTP/1.1\r\n\r\n", "<"+ok+"Content-Length: 5\r\n\r\nab", "<"+gap(90), "<尾部", "<"+ok+"Content-Length: 1\r\n\r\n2"), []string{
			`1 客户端 GET /a HTTP/1.1 | none ""`, `2 客户端 GET /b HTTP/1.1 | none ""`,
			`3 服务端 HTTP/1.1 200 OK | partial "ab" ← GET /a`, `5 服务端 片段 "尾部"`, `6 服务端 HTTP/1.1 200 OK | complete "2" ← GET /b`}},
		{"HEAD 的响应声明长度但没有正文", talk(">HEAD /f HTTP/1.1\r\n\r\n", "<"+ok+"Content-Length: 9\r\n\r\n"), []string{
			`1 客户端 HEAD /f HTTP/1.1 | none ""`, `2 服务端 HTTP/1.1 200 OK | none "" ← HEAD /f`}},
		{"100 不算作请求的响应", talk(">PUT /f HTTP/1.1\r\nContent-Length: 1\r\n\r\n1", "<HTTP/1.1 100 Continue\r\n\r\n", "<HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"), []string{
			`1 客户端 PUT /f HTTP/1.1 | complete "1"`, `2 服务端 HTTP/1.1 100 Continue | none ""`, `3 服务端 HTTP/1.1 201 Created | none "" ← PUT /f`}},
		{"没有声明长度时读到连接结束", talk(">GET / HTTP/1.0\r\n\r\n", "<HTTP/1.0 200 OK\r\n\r\nab", "<cd"), []string{
			`1 客户端 GET / HTTP/1.0 | none ""`, `2 服务端 HTTP/1.0 200 OK | complete "abcd" ← GET /`}},
		{"从报文中间开始抓取", talk(">续传内容", ">GET / HTTP/1.1\r\n\r\n", "<"+ok+"Content-Length: 1\r\n\r\n1"), []string{
			`1 客户端 片段 "续传内容"`, `2 客户端 GET / HTTP/1.1 | none ""`, `3 服务端 HTTP/1.1 200 OK | complete "1" ← GET /`}},
		{"伪装成 HTTP 的内容另成一段", talk(">GET / HTTP/1.1\r\n\r\n", ">隧道上行", "<"+ok+"Transfer-Encoding: chunked\r\n\r\n", "<隧道下行"), []string{
			`1 客户端 GET / HTTP/1.1 | none ""`, `2 客户端 片段 "隧道上行"`, `3 服务端 HTTP/1.1 200 OK | none "" ← GET /`, `4 服务端 片段 "隧道下行"`}},
		{"分块在中途中断时保留已有内容", talk("<" + ok + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n9\r\nde"), []string{`1 服务端 HTTP/1.1 200 OK | partial "abcde"`}},
		{"两端认反时换回来", talk("<GET / HTTP/1.1\r\n\r\n", ">"+ok+"Content-Length: 1\r\n\r\n1"), []string{
			`1 客户端 GET / HTTP/1.1 | none ""`, `2 服务端 HTTP/1.1 200 OK | complete "1" ← GET /`}},
		{"压缩正文没有抓全时保留已解出的部分", talk("<" + ok + "Content-Encoding: gzip\r\nContent-Length: 9000\r\n\r\n" + squeezed[:len(squeezed)-12]), nil},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got, found := httpMessages(test.input)
			if !found {
				t.Fatal("没有识别出报文")
			}
			if test.want == nil {
				message := got.Segments[0].HTTP
				if body := got.Segments[0].Bytes[message.Head:]; !bytes.HasPrefix(body, []byte("压缩内容")) || message.Body != "partial" || message.Packed {
					t.Fatalf("%s %+v", describe(got), message)
				}
				return
			}
			if text := describe(got); text != strings.Join(test.want, "\n")+"\n" {
				t.Fatalf("拆分结果不正确：\n%s", text)
			}
		})
	}
	if swapped, _ := httpMessages(talk("<GET / HTTP/1.1\r\n\r\n")); swapped.Client.Address != "b" {
		t.Error("两端地址没有随方向一起换回")
	}
	if _, found := httpMessages(talk(">SSH-2.0-client\r\n", "<SSH-2.0-server\r\n")); found {
		t.Error("其他协议被当作 HTTP")
	}
}

func TestHTTPMessagesDecodeBodies(t *testing.T) {
	const text = `{"结果":"正常"}`
	open := func(headers, body string) (*HTTPMessage, string) {
		t.Helper()
		got, _ := httpMessages(talk("<HTTP/1.1 200 OK\r\n" + headers + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body))
		segment := got.Segments[0]
		return segment.HTTP, string(segment.Bytes[segment.HTTP.Head:])
	}
	for encoding, body := range map[string]string{
		"gzip": packed(t, "gzip", text), "X-GZIP": packed(t, "gzip", text), "deflate": packed(t, "zlib", text), "Deflate": packed(t, "flate", text),
		"br": packed(t, "br", text), "zstd": packed(t, "zstd", text), "identity": text, "gzip, br": packed(t, "br", packed(t, "gzip", text)),
	} {
		message, got := open("Content-Type: Application/JSON; Charset=\"UTF-8\"\r\nContent-Encoding: "+encoding+"\r\n", body)
		if got != text || message.Packed || message.Body != "complete" || message.Type != "application/json" || message.Charset != "utf-8" || message.Captured != int64(len(body)) {
			t.Errorf("%s 没有解开：%q %+v", encoding, got, message)
		}
	}
	for encoding, body := range map[string]string{"gzip": "不是压缩数据", "compress": "旧式压缩"} {
		if message, got := open("Content-Encoding: "+encoding+"\r\n", body); got != body || !message.Packed {
			t.Errorf("%s 解不开时应保留原始内容：%q %+v", encoding, got, message)
		}
	}
	if message, _ := open("Content-Type: text html;;=\r\n", "x"); message.Type != "text html" {
		t.Error("不规范的类型没有保留", message.Type)
	}
	// 很小的压缩数据可以解出极大的内容，整条会话共用上限。
	bomb := packed(t, "gzip", strings.Repeat("0", maxHTTPDecoded+1024))
	part := "<HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(bomb)) + bomb
	got, _ := httpMessages(talk(part, part))
	total := 0
	for _, segment := range got.Segments {
		total += len(segment.Bytes) - segment.HTTP.Head
		if !segment.HTTP.Limited {
			t.Error("超出上限没有说明")
		}
	}
	if total != maxHTTPDecoded {
		t.Error("解压内容超出上限", total)
	}
}
