package platform

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/kkx600/StarBeacon/internal/model"
)

func eventWith(t *testing.T, source, destination, transport string, original map[string]any) model.Alert {
	t.Helper()
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var event model.Alert
	event.Timestamp = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	event.Source, event.Destination = model.Endpoint{IP: source, Port: 50000}, model.Endpoint{IP: destination, Port: 8090}
	event.Network.Transport, event.Network.Protocol, event.Event.Original = transport, "http", string(raw)
	return event
}

func TestEventPacketsRebuildStreamPayload(t *testing.T) {
	payload := "POST /login HTTP/1.1\r\nHost: example.test\r\n\r\n" + strings.Repeat("x", 3000)
	encoded := base64.StdEncoding.EncodeToString([]byte(payload))
	for name, c := range map[string]struct {
		source, destination, direction string
		client                         layers.TCPPort
	}{
		"请求":   {"192.0.2.1", "198.51.100.2", "to_server", 50000},
		"响应":   {"192.0.2.1", "198.51.100.2", "to_client", 8090},
		"IPv6": {"2001:db8::1", "2001:db8::2", "to_server", 50000},
	} {
		t.Run(name, func(t *testing.T) {
			event := eventWith(t, c.source, c.destination, "TCP", map[string]any{"direction": c.direction, "stream": 1, "payload": encoded, "packet": base64.StdEncoding.EncodeToString(make([]byte, 66)), "flow": map[string]string{"start": "2026-12-01T15:59:00.000000+0800"}})
			packets, err := readEventPackets(event)
			if err != nil || !packets.session() || !packets.FlowStart.Equal(event.Timestamp.Add(-time.Minute)) {
				t.Fatal("没有读取会话信息", packets, err)
			}
			var file bytes.Buffer
			if err := packets.write(&file); err != nil {
				t.Fatal(err)
			}
			reader, err := pcapgo.NewReader(&file)
			if err != nil {
				t.Fatal(err)
			}
			var rebuilt []byte
			for i := 0; ; i++ {
				raw, _, err := reader.ReadPacketData()
				if err != nil {
					if i != 6 || string(rebuilt) != payload {
						t.Fatal("载荷没有完整还原", i, len(rebuilt))
					}
					return
				}
				packet := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
				if packet.ErrorLayer() != nil {
					t.Fatal(packet.ErrorLayer().Error())
				}
				segment := packet.TransportLayer().(*layers.TCP)
				if i == 0 && (!segment.SYN || segment.ACK || segment.SrcPort != c.client) {
					t.Fatal("握手没有由客户端发起", segment.SrcPort)
				}
				rebuilt = append(rebuilt, segment.Payload...)
			}
		})
	}
}

func TestEventPacketsUseTriggerPacketAndExplainMissingContent(t *testing.T) {
	frame := make([]byte, 80)
	event := eventWith(t, "192.0.2.1", "198.51.100.2", "UDP", map[string]any{"stream": 0, "payload": "QUJD", "packet": base64.StdEncoding.EncodeToString(frame)})
	packets, err := readEventPackets(event)
	if err != nil {
		t.Fatal(err)
	}
	var file bytes.Buffer
	if err := packets.write(&file); err != nil {
		t.Fatal(err)
	}
	reader, err := pcapgo.NewReader(&file)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _, err := reader.ReadPacketData(); err != nil || !bytes.Equal(raw, frame) {
		t.Fatal("没有保留触发记录的数据包", err)
	}
	empty, err := readEventPackets(eventWith(t, "192.0.2.1", "198.51.100.2", "TCP", map[string]any{"event_type": "flow"}))
	if err != nil || !errors.Is(empty.write(&file), errNoEventPackets) {
		t.Fatal("没有内容时应说明原因", err)
	}
	if _, err := readEventPackets(eventWith(t, "192.0.2.1", "198.51.100.2", "TCP", map[string]any{"payload": "%%"})); err == nil {
		t.Fatal("没有拒绝无效的载荷编码")
	}
}
