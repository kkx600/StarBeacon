//go:build packetnative

package packetanalysis

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type tlsRecord struct {
	server bool
	data   []byte
}

type recordingConn struct {
	net.Conn
	server  bool
	mu      *sync.Mutex
	records *[]tlsRecord
}

func (c recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	*c.records = append(*c.records, tlsRecord{c.server, bytes.Clone(p)})
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// tlsSession 完成一次真实的 TLS 握手和 HTTP 请求，返回按顺序排列的报文与会话密钥日志。
func tlsSession(t *testing.T, version uint16) ([][]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"secure.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var records []tlsRecord
	var keys bytes.Buffer
	near, far := net.Pipe()
	server := tls.Server(recordingConn{far, true, &mu, &records}, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}, MinVersion: version, MaxVersion: version})
	client := tls.Client(recordingConn{near, false, &mu, &records}, &tls.Config{InsecureSkipVerify: true, ServerName: "secure.example.test", KeyLogWriter: &keys, MinVersion: version, MaxVersion: version})
	go func() {
		defer far.Close()
		request, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\nsecret "+request.URL.Path[1:6])
	}()
	if _, err := io.WriteString(client, "GET /login HTTP/1.1\r\nHost: secure.example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(response.Body); err != nil || string(body) != "secret login" {
		t.Fatal(string(body), err)
	}
	_ = near.Close()

	ends := map[bool]struct {
		ip   net.IP
		port layers.TCPPort
	}{false: {net.IP{192, 0, 2, 10}, 50000}, true: {net.IP{192, 0, 2, 20}, 443}}
	next := map[bool]uint32{false: 1000, true: 9000}
	var frames [][]byte
	send := func(server, syn bool, payload []byte) {
		from, to := ends[server], ends[!server]
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: from.ip, DstIP: to.ip}
		segment := &layers.TCP{SrcPort: from.port, DstPort: to.port, Seq: next[server], Ack: next[!server], SYN: syn, ACK: !syn || server, PSH: len(payload) > 0, Window: 64240}
		if syn && !server {
			segment.Ack = 0
		}
		_ = segment.SetNetworkLayerForChecksum(ip)
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
			&layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}, ip, segment, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, bytes.Clone(buffer.Bytes()))
		next[server] += uint32(len(payload))
		if syn {
			next[server]++
		}
	}
	send(false, true, nil)
	send(true, true, nil)
	send(false, false, nil)
	mu.Lock()
	defer mu.Unlock()
	for _, record := range records {
		for data := record.data; len(data) > 0; {
			size := min(len(data), 1400)
			send(record.server, false, data[:size])
			data = data[size:]
		}
	}
	return frames, keys.Bytes()
}

func TestNativeBrowseDecryptsWithSessionKeys(t *testing.T) {
	runner := nativeRunner(t)
	for name, version := range map[string]uint16{"TLS 1.3": tls.VersionTLS13, "TLS 1.2 ECDHE": tls.VersionTLS12} {
		t.Run(name, func(t *testing.T) {
			frames, log := tlsSession(t, version)
			keys, count, skipped, err := ReadKeyLog(log)
			if err != nil || count == 0 || skipped != 0 {
				t.Fatal("没有接受 Go 生成的会话密钥日志", count, skipped, err)
			}
			input := nativeCapture(t, frames)
			sealed, err := runner.Browse(t.Context(), input.Name(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer sealed.Close()
			if page, err := sealed.Page(t.Context(), "http", 0, 10); err != nil || page.Matched != 0 {
				t.Fatal("没有密钥时不应看到明文", page, err)
			}
			material, err := privateKeyFile(keys)
			if err != nil {
				t.Fatal(err)
			}
			defer material.Close()
			opened, err := runner.Browse(t.Context(), input.Name(), material, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer opened.Close()
			page, err := opened.Page(t.Context(), "tls && http", 0, 10)
			if err != nil || page.Matched != 2 || page.Items[0].Info != "GET /login HTTP/1.1" {
				t.Fatal("没有解密出 HTTP 请求和响应", page, err)
			}
			frame, err := opened.Frame(t.Context(), page.Items[1].Number)
			if err != nil {
				t.Fatal(err)
			}
			plain := false
			for _, source := range frame.Sources {
				plain = plain || strings.HasPrefix(source.Name, "Decrypted TLS") && bytes.Contains(source.Bytes, []byte("secret login"))
			}
			if !plain {
				t.Fatal("没有返回解密后的字节", len(frame.Sources))
			}
			for _, stream := range frame.Streams {
				if stream.Protocol != "TLS" {
					continue
				}
				follow, err := opened.Follow(t.Context(), stream)
				if err != nil || len(follow.Segments) != 2 || !strings.Contains(string(follow.Segments[1].Bytes), "secret login") {
					t.Fatal("追踪 TLS 流没有得到明文", follow, err)
				}
				return
			}
			t.Fatal("没有可追踪的 TLS 流", frame.Streams)
		})
	}
}
