//go:build packetnative

package packetanalysis

import (
	"bytes"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// 各协议都放在非标准端口上，端口由检测引擎的协议标识给出，会话内容须逐字节还原。
func TestNativeConversationRestoresProtocolsOnUnusualPorts(t *testing.T) {
	runner := nativeRunner(t)
	mysqlGreeting := append([]byte{0x4a, 0, 0, 0, 0x0a}, append([]byte("8.0.36\x00\x08\x00\x00\x00abcdefgh\x00\xff\xf7\xff\x02\x00\xff\xdf\x15"), append(make([]byte, 10), []byte("ijklmnopqrst\x00mysql_native_password\x00")...)...)...)
	mysqlGreeting[0] = byte(len(mysqlGreeting) - 4)
	cases := []struct {
		engine, shown string
		client        []byte
		server        []byte
	}{
		{"http", "HTTP", []byte("GET /admin HTTP/1.1\r\nHost: example.test\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")},
		{"redis", "RESP", []byte("*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"), []byte("$5\r\nvalue\r\n")},
		{"smtp", "SMTP", []byte("EHLO client.test\r\n"), []byte("250 mail.test\r\n")},
		{"ftp", "FTP", []byte("USER anonymous\r\n"), []byte("331 Password required\r\n")},
		{"pop3", "POP", []byte("USER sample\r\n"), []byte("+OK\r\n")},
		{"imap", "IMAP", []byte("a1 CAPABILITY\r\n"), []byte("* CAPABILITY IMAP4rev1\r\na1 OK done\r\n")},
		{"telnet", "TELNET", []byte("\xff\xfb\x18ls\r\n"), []byte("\xff\xfd\x18file\r\n")},
		{"ssh", "SSHv2", []byte("SSH-2.0-client\r\n"), []byte("SSH-2.0-server\r\n")},
		{"pgsql", "PGSQL", []byte("Q\x00\x00\x00\x0eSELECT 1;\x00"), []byte("Z\x00\x00\x00\x05I")},
		{"mqtt", "MQTT", []byte("\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03abc"), []byte("\x20\x02\x00\x00")},
		{"modbus", "Modbus/TCP", []byte("\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01"), []byte("\x00\x01\x00\x00\x00\x05\x01\x03\x02\x00\x07")},
		{"mysql", "MySQL", nil, mysqlGreeting},
	}
	for _, test := range cases {
		t.Run(test.engine, func(t *testing.T) {
			const port = 18777
			frames, at := conversationFrames(t, port, test.client, test.server)
			name := DecodeHint(test.engine, "TCP")
			if name == "" {
				t.Fatal("协议没有对应的解析设置")
			}
			session, err := runner.Browse(t.Context(), nativeCapture(t, frames).Name(), nil, map[string]uint16{name: port})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			got, err := session.Conversation(t.Context(), at)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(got.Protocols, test.shown) {
				t.Fatal("没有识别出协议", got.Protocols)
			}
			var client, server []byte
			for _, part := range got.Segments {
				if part.Server {
					server = append(server, part.Bytes...)
				} else {
					client = append(client, part.Bytes...)
				}
			}
			if !bytes.Equal(client, test.client) || !bytes.Equal(server, test.server) {
				t.Fatalf("会话内容不一致：客户端 %q，服务端 %q", client, server)
			}
		})
	}
}

// 响应没有抓全、中间有漏抓时，解析器自己的 HTTP 还原会丢掉整个响应，这里须保留头部和已抓到的正文。
func TestNativeConversationKeepsIncompleteResponses(t *testing.T) {
	const port = 18777
	frames, at := exchangeFrames(t, port,
		exchange{payload: "GET /first HTTP/1.1\r\nHost: example.test\r\n\r\nGET /second HTTP/1.1\r\nHost: example.test\r\n\r\n"},
		exchange{reply: true, payload: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\nabcd"},
		exchange{reply: true, payload: "efgh", lost: true},
		exchange{reply: true, payload: "ijkl"},
		exchange{},
		exchange{reply: true, payload: "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n开头"},
		exchange{},
	)
	session, err := nativeRunner(t).Browse(t.Context(), nativeCapture(t, frames).Name(), nil, map[string]uint16{DecodeHint("http", "TCP"): port})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	got, err := session.Conversation(t.Context(), at)
	if err != nil {
		t.Fatal(err)
	}
	want := `4 客户端 GET /first HTTP/1.1 | none ""
4 客户端 GET /second HTTP/1.1 | none ""
5 服务端 HTTP/1.1 200 OK | partial "abcdijkl" ← GET /first
8 服务端 HTTP/1.1 200 OK | partial "开头" ← GET /second
`
	if text := describe(got.BrowseFollow); got.Protocol != "HTTP" || text != want {
		t.Fatalf("%s 还原结果不正确：\n%s", got.Protocol, text)
	}
}

type exchange struct {
	reply, lost bool
	payload     string
}

func conversationFrames(t *testing.T, port layers.TCPPort, client, server []byte) ([][]byte, time.Time) {
	t.Helper()
	// MySQL 等协议由服务端先发送。
	if len(client) == 0 {
		return exchangeFrames(t, port, exchange{reply: true, payload: string(server)})
	}
	return exchangeFrames(t, port, exchange{payload: string(client)}, exchange{reply: true, payload: string(server)})
}

func exchangeFrames(t *testing.T, port layers.TCPPort, steps ...exchange) ([][]byte, time.Time) {
	t.Helper()
	a, b := net.IP{192, 0, 2, 1}, net.IP{192, 0, 2, 2}
	next := map[bool]uint32{false: 100, true: 500}
	var frames [][]byte
	send := func(reply, syn, lost bool, payload []byte) {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: a, DstIP: b}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: port, Seq: next[reply], Ack: next[!reply], SYN: syn, ACK: !syn || reply, PSH: len(payload) > 0, Window: 64240}
		if reply {
			ip.SrcIP, ip.DstIP, tcp.SrcPort, tcp.DstPort = b, a, port, 40000
		}
		if !tcp.ACK {
			tcp.Ack = 0
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		buffer := gopacket.NewSerializeBuffer()
		ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		if !lost {
			frames = append(frames, bytes.Clone(buffer.Bytes()))
		}
		next[reply] += uint32(len(payload))
		if syn {
			next[reply]++
		}
	}
	send(false, true, false, nil)
	send(true, true, false, nil)
	send(false, false, false, nil)
	for _, step := range steps {
		send(step.reply, false, step.lost, []byte(step.payload))
	}
	return frames, time.Unix(1700000000+int64(len(frames)), 0)
}
