package packetarchive

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	bolt "go.etcd.io/bbolt"
)

const ruleClient, ruleServer = "192.0.2.10", "198.51.100.20"

// ruleFrame 生成一个双向 UDP 会话的报文，每帧 400 字节载荷。
func ruleFrame(t *testing.T, client uint16, server uint16, reply bool, at time.Time) sessionFrame {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(ruleClient), DstIP: net.ParseIP(ruleServer)}
	udp := &layers.UDP{SrcPort: layers.UDPPort(client), DstPort: layers.UDPPort(server)}
	if reply {
		ip.SrcIP, ip.DstIP, udp.SrcPort, udp.DstPort = ip.DstIP, ip.SrcIP, udp.DstPort, udp.SrcPort
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	data := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(data, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(make([]byte, 400))); err != nil {
		t.Fatal(err)
	}
	raw := data.Bytes()
	return sessionFrame{raw: raw, info: gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}}
}

func ruleSessions(t *testing.T, at time.Time, ports ...uint16) []sessionFrame {
	t.Helper()
	var frames []sessionFrame
	for i := range 10 {
		for _, port := range ports {
			for _, reply := range []bool{false, true} {
				at = at.Add(time.Microsecond)
				frames = append(frames, ruleFrame(t, port, 9000+port%10, reply, at.Add(time.Duration(i)*time.Millisecond)))
			}
		}
	}
	return frames
}

func TestRulesDecideRetentionBeforeTheMode(t *testing.T) {
	const rules = `,"protect":["203.0.113.0/24"],"rules":[
		{"ports":["9001"],"keep":"prefix","bytes":1024},
		{"ports":["9002","9005"],"keep":"metadata"},
		{"ports":["9003"],"keep":"none"},
		{"networks":["192.0.2.0/24"],"ports":["9004"],"protocols":["udp"],"keep":"all"},
		{"ports":["9006"],"protocols":["tcp"],"keep":"metadata"}]}`
	// 每个方向 10 帧，每帧 442 字节，保留 1024 字节时留下前 3 帧。
	kept := map[string][6]int{
		"full":       {6, 0, 0, 20, 20, 20},
		"smart":      {6, 0, 0, 20, 20, 20},
		"alert_only": {6, 0, 0, 20, 20, 0},
	}
	for mode, want := range kept {
		t.Run(mode, func(t *testing.T) {
			s, db := retentionSpool(t)
			installRetention(t, s, `{"network_domain":"test_domain","revision":4,"dedup_millis":0,"mode":"`+mode+`"`+rules)
			at := captureHeader().StartedAt
			frames := ruleSessions(t, at, 40001, 40002, 40003, 40004, 40005, 40006)
			pending := hotRetention(t, s, "rules_"+mode, at, frames)
			// 40005 按规则只留元数据，但命中了告警，须完整保留。
			raw := `{"event_type":"alert","in_iface":"eth0","proto":"UDP","timestamp":"` + frames[0].info.Timestamp.Format(time.RFC3339Nano) + `","src_ip":"` + ruleServer + `","src_port":9005,"dest_ip":"` + ruleClient + `","dest_port":40005}`
			if err := db.Update(func(tx *bolt.Tx) error {
				return RecordRetentionAlert(tx, []byte(raw), "rule_alert", frames[0].info.Timestamp)
			}); err != nil {
				t.Fatal(err)
			}
			sealRetention(t, pending, at.Add(time.Second))
			row, file := retainedRecord(t, s, pending.ID)
			summary := row.Capture.Retention
			if row.Code != "" || string(summary.Mode) != mode || summary.Rules != 5 || summary.OriginalPackets != uint64(len(frames)) || len(row.Manifest.Sessions) != 6 {
				t.Fatal("留存摘要不正确", row.Code, summary, len(row.Manifest.Sessions))
			}
			got := [6]int{}
			reader, err := pcapgo.NewNgReader(file, pcapgo.DefaultNgReaderOptions)
			if err != nil {
				t.Fatal(err)
			}
			for {
				raw, _, err := reader.ReadPacketData()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				frame := retentionFlow(raw, nil)
				client := max(frame.key.A.Port(), frame.key.B.Port())
				got[client-40001]++
			}
			if got != want {
				t.Fatal("各会话保留的报文数不符", got, want)
			}
		})
	}
}

func TestCaptureSkipsRuleTrafficBeforeDiskAndCountsIt(t *testing.T) {
	s, _ := retentionSpool(t)
	installRetention(t, s, `{"network_domain":"test_domain","revision":1,"mode":"full","observe":["203.0.113.0/24"],"rules":[{"ports":["9003"],"keep":"none"}]}`)
	header := captureHeader()
	clock := header.StartedAt
	frames := ruleSessions(t, clock, 40003, 40004)
	ctx, cancel := context.WithCancelCause(context.Background())
	next := 0
	source := &captureFixture{stats: func() (*uint64, error) { v := uint64(0); return &v, nil }}
	source.read = func() ([]byte, gopacket.CaptureInfo, *uint16, error) {
		if next == len(frames) {
			cancel(ErrConfiguration)
			return nil, gopacket.CaptureInfo{}, nil, ErrPollTimeout
		}
		frame := frames[next]
		next++
		clock = frame.info.Timestamp
		return frame.raw, frame.info, nil, nil
	}
	var last CaptureProgress
	if err := CapturePackets(ctx, s, header, 30*time.Second, source, func() time.Time { return clock }, func(status CaptureProgress) { last = status }); err != nil {
		t.Fatal(err)
	}
	rows, err := s.List()
	if err != nil || len(rows) != 1 || rows[0].Capture.Packets != 20 {
		t.Fatal("按规则应丢弃的报文写入了磁盘", len(rows), err)
	}
	if last.DurablePackets != uint64(len(frames)) {
		t.Fatal("按规则跳过的报文没有计入已处理数", last.DurablePackets, len(frames))
	}
}

func TestSealedSegmentsReleaseUnusedReservation(t *testing.T) {
	s, _ := testSpool(t)
	s.SegmentBytes, s.Quota = 16<<20, 64<<20
	s.RetentionFile = filepath.Join(t.TempDir(), "retention.json")
	if err := EnsureRetentionFile(s.RetentionFile); err != nil {
		t.Fatal(err)
	}
	installRetention(t, s, `{"network_domain":"kept","revision":2,"mode":"full"}`)
	if err := EnsureRetentionFile(s.RetentionFile); err != nil {
		t.Fatal(err)
	}
	if o, err := s.RetentionObservation(); err != nil || o.Policy.NetworkDomain != "kept" {
		t.Fatal("已有的策略被默认内容覆盖", o, err)
	}
	at := captureHeader().StartedAt
	pending := hotRetention(t, s, "small_segment", at, ruleSessions(t, at, 40001))
	full, err := s.Reserved()
	if err != nil || full != s.SegmentBytes*3+packetReservationOverhead {
		t.Fatal("写入期间没有按上限预留", full, err)
	}
	sealRetention(t, pending, at.Add(time.Second))
	sealed, err := s.Reserved()
	if err != nil || sealed >= full/2 || sealed < 3*20*400 {
		t.Fatal("封存后没有按实际大小占用", sealed, full, err)
	}
	row, _ := retainedRecord(t, s, pending.ID)
	if row.State != "ready" || row.Capture.Packets != 20 {
		t.Fatal("缩减后不能完成归档", row.State, row.Capture.Packets)
	}
}
