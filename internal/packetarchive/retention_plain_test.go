package packetarchive

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func retentionTuple(server uint16, transport string) flowKey {
	key, _ := orderedFlow(netip.MustParseAddrPort("192.0.2.10:40000"), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.20"), server), transport, "")
	return key
}

func wireWords(words ...uint32) []byte {
	var data []byte
	for _, word := range words {
		data = binary.BigEndian.AppendUint32(data, word)
	}
	return data
}

func TestPlainRetentionRequiresWireEvidenceAndRejectsEncryption(t *testing.T) {
	now := time.Now()
	smb := func(signature uint32, length int) []byte {
		return append(wireWords(uint32(length), signature), make([]byte, length-4)...)
	}
	for _, port := range []uint16{445, 139} {
		var flow plainRetentionFlow
		key := retentionTuple(port, "tcp")
		if port == 139 {
			flow.tcp(key, 0, now, append(wireWords(0x81000044), make([]byte, 68)...))
			flow.tcp(key, 1, now, wireWords(0x82000000, 0x85000000))
		}
		first := smb(0xfe534d42, 1024)
		for at := 0; at < len(first); at += 7 {
			flow.tcp(key, 0, now, first[at:min(at+7, len(first))])
		}
		flow.tcp(key, 1, now, smb(0xff534d42, 32))
		flow.tcp(key, 1, now, smb(0xfc534d42, 48))
		if flow.protocol() != "smb" {
			t.Fatal("跨包的明文 SMB 帧未被识别")
		}
		flow.tcp(key, 1, now, smb(0xfd534d42, 96))
		if flow.protocol() != "" {
			t.Fatal("进入 SMB 加密后仍被当作明文")
		}
	}
	key := retentionTuple(445, "tcp")
	var unrecognized plainRetentionFlow
	unrecognized.tcp(key, 1, now, []byte("not SMB bytes"))
	if unrecognized.protocol() != "" {
		t.Fatal("仅凭端口认定 SMB")
	}
	call := wireWords(11, 0, 2, 100003, 3, 7, 1, 0, 0, 0, 1)
	reply := wireWords(11, 1, 0, 0, 0, 0, 1)
	for _, transport := range []string{"tcp", "udp"} {
		nfs := retentionTuple(2049, transport)
		var flow plainRetentionFlow
		if transport == "tcp" {
			record := append(wireWords(uint32(len(call))), call...)
			record = append(record, wireWords(0x80000004, 12)...)
			flow.tcp(nfs, 0, now, record[:2])
			flow.tcp(nfs, 0, now, record[2:15])
			flow.tcp(nfs, 0, now, record[15:])
			flow.tcp(nfs, 1, now, append(wireWords(0x80000000|uint32(len(reply))), reply...))
		} else {
			flow.udp(nfs, 0, call)
			flow.udp(nfs, 1, reply)
			flow.udp(retentionTuple(53, "udp"), 0, call)
		}
		if flow.protocol() != "nfs" {
			t.Fatal("未核对真实 NFS 程序及回执", transport)
		}
		protected := wireWords(12, 0, 2, 100003, 3, 6, 6, 0, 0, 0)
		if transport == "tcp" {
			flow.tcp(nfs, 0, now, append(wireWords(0x80000000|uint32(len(protected))), protected...))
		} else {
			flow.udp(nfs, 0, protected)
		}
		if flow.protocol() != "" {
			t.Fatal("RPCSEC_GSS 流进入明文裁剪", transport)
		}
	}
	var short plainRetentionFlow
	short.tcp(retentionTuple(2049, "tcp"), 0, now, wireWords(0x80000004, 1))
	if short.protocol() != "" {
		t.Fatal("短 RPC 记录被信任")
	}
}

func TestNFSOverUDPUsesASeparateWholePacketBudgetPerDirection(t *testing.T) {
	const payloadBytes = 1200
	const prefixBytes = 1 << 20
	const keepPerDirection = (prefixBytes + payloadBytes - 1) / payloadBytes
	const packetsPerDirection = keepPerDirection + 2
	s, _ := retentionSpool(t)
	s.SegmentBytes = 4 << 20
	installRetention(t, s, `{"network_domain":"nfs_udp","revision":1,"mode":"smart","dedup_millis":0}`)
	start := time.Now().UTC()
	key := retentionTuple(2049, "udp")
	frames := make([]sessionFrame, 0, packetsPerDirection*2)
	for i := range packetsPerDirection {
		call := wireWords(uint32(i+1), 0, 2, 100003, 3, 7, 1, 0, 0, 0, 1)
		reply := wireWords(uint32(i+1), 1, 0, 0, 0, 0, 1)
		for dir, header := range [][]byte{call, reply} {
			source, target := key.A, key.B
			if dir == 1 {
				source, target = target, source
			}
			payload := make([]byte, payloadBytes)
			copy(payload, header)
			eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
			ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: source.Addr().AsSlice(), DstIP: target.Addr().AsSlice()}
			udp := &layers.UDP{SrcPort: layers.UDPPort(source.Port()), DstPort: layers.UDPPort(target.Port())}
			if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			data := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(data, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(payload)); err != nil {
				t.Fatal(err)
			}
			raw := data.Bytes()
			info := gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(len(frames)+1) * time.Millisecond), CaptureLength: len(raw), Length: len(raw)}
			frames = append(frames, sessionFrame{raw: raw, info: info})
		}
	}
	pending := hotRetention(t, s, "nfs_udp_prefix", start, frames)
	sealRetention(t, pending, start.Add(5*time.Second))
	row, _ := retainedRecord(t, s, pending.ID)
	if row.Manifest.Capture.Packets != 2*keepPerDirection || len(row.Manifest.Sessions) != 1 {
		t.Fatal("UDP 会话未按独立方向保留跨界整包", row.Manifest.Capture.Packets)
	}
	flow := row.Manifest.Sessions[0]
	if flow.Protocol != "nfs" || flow.State != retainPrefix {
		t.Fatal("UDP 文件传输未按明文 NFS 裁剪", flow)
	}
}

func TestFTPDataRequiresUniqueNegotiationAndMatchingPeers(t *testing.T) {
	now := time.Now()
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")
	for _, item := range []struct {
		command, response string
		port              uint16
		active, valid     bool
	}{
		{"PASV", "227 Entering Passive Mode (198,51,100,20,82,10)", 21002, false, true},
		{"EPSV", "229 Entering Extended Passive Mode (|||21003|)", 21003, false, true},
		{"PORT 192,0,2,10,82,12", "200 PORT accepted", 21004, true, true},
		{"EPRT |1|192.0.2.10|21005|", "200 EPRT accepted", 21005, true, true},
		{"PORT 203,0,113,9,82,12", "200 PORT accepted", 21004, true, false},
		{"PASV", "227 Entering Passive Mode (203,0,113,1,82,10)", 21002, false, false},
		{"EPSV", "229 Entering Extended Passive Mode (|bad||21003|)", 21003, false, false},
		{"EPRT |2|192.0.2.10|21005|", "200 EPRT accepted", 21005, true, false},
		{"EPRT invalid", "200 EPRT accepted", 21005, true, false},
		{"PORT 192,0,2,300,82,12", "200 PORT accepted", 21004, true, false},
		{"PORT 192,0,2,10", "200 PORT accepted", 21004, true, false},
	} {
		t.Run(item.command+" "+item.response, func(t *testing.T) {
			control := retentionFlowState{RetentionSession: RetentionSession{flowKey: retentionTuple(21, "tcp")}, synSeen: true}
			control.plain.tcp(control.flowKey, 1, now, []byte("220-欢迎\r\n220 受控 FTP\r"))
			control.plain.tcp(control.flowKey, 1, now, []byte("\n"))
			control.plain.tcp(control.flowKey, 0, now, []byte(item.command+"\r\n"))
			control.plain.tcp(control.flowKey, 1, now, []byte(item.response+"\r\n"))
			from, to := netip.AddrPortFrom(client, 43333), netip.AddrPortFrom(server, item.port)
			if item.active {
				from, to = netip.AddrPortFrom(server, 20), netip.AddrPortFrom(client, item.port)
			}
			key, direction := orderedFlow(from, to, "tcp", "")
			data := retentionFlowState{RetentionSession: RetentionSession{flowKey: key}, synSeen: true, synDir: direction, synAt: now.Add(time.Second)}
			unrelated := data
			unrelated.VLAN = "4"
			expired := data
			expired.synAt = now.Add(time.Minute)
			flows := []retentionFlowState{control, data, unrelated, expired}
			bindFTPData(flows)
			if flows[1].ftpData != item.valid || flows[2].ftpData || flows[3].ftpData {
				t.Fatal("FTP 数据通道身份、地址或时限不一致")
			}
			flows = append(flows, data)
			bindFTPData(flows)
			if flows[1].ftpData || flows[4].ftpData {
				t.Fatal("歧义的数据连接被选择")
			}
			control.plain.tcp(control.flowKey, 0, now.Add(time.Second), []byte("AUTH TLS\r\n"))
			flows = []retentionFlowState{control, data}
			bindFTPData(flows)
			if flows[1].ftpData {
				t.Fatal("加密协商后仍使用旧的 FTP 数据端口")
			}
		})
	}
	if ep := ftpEndpoint("|2|2001:db8::10|21005|", true); ep.Port() != 21005 || !ep.Addr().Is6() {
		t.Fatal("IPv6 EPRT 地址解析失败", ep)
	}
}

func TestFTPDataDoesNotUseIncompleteOrRejectedNegotiation(t *testing.T) {
	now := time.Now()
	key := retentionTuple(21, "tcp")
	for _, item := range []struct {
		name     string
		greeting string
		command  string
		response string
	}{
		{"未看到服务端登录问候", "", "PASV", "227 Passive (198,51,100,20,82,10)"},
		{"协商已被拒绝", "220 FTP", "PASV", "425 Failed\r\n227 Passive (198,51,100,20,82,10)"},
		{"被动回复缺少地址", "220 FTP", "PASV", "227 Passive"},
		{"扩展回复缺少端口", "220 FTP", "EPSV", "229 Extended Passive (|||)"},
		{"扩展回复越界", "220 FTP", "EPSV", "229 Extended Passive (|||65536|)"},
		{"协商行超长", "220 FTP", strings.Repeat("x", maxFTPLine) + "\r\nPASV", "227 Passive (198,51,100,20,82,10)"},
	} {
		t.Run(item.name, func(t *testing.T) {
			probe := ftpProbe{serverDir: 1}
			probe.consume(key, 1, now, []byte(item.greeting+"\r\n"))
			probe.consume(key, 0, now, []byte(item.command+"\r\n"))
			probe.consume(key, 1, now, []byte(item.response+"\r\n"))
			if len(probe.links) != 0 {
				t.Fatal("未完成的明文协商产生了可裁剪的数据连接")
			}
		})
	}
	probe := ftpProbe{serverDir: 1}
	probe.consume(key, 1, now, []byte("220 FTP\r\n"))
	for range maxFTPLinks + 1 {
		probe.consume(key, 0, now, []byte("EPSV\r\n"))
		probe.consume(key, 1, now, []byte("229 Extended Passive (|||21003|)\r\n"))
	}
	if !probe.rejected || len(probe.links) != maxFTPLinks {
		t.Fatal("超出协商预算后仍可匹配 FTP 数据通道")
	}
}

func TestMirrorQueueAdaptsToPacketRateAndRetainsBeyondWindow(t *testing.T) {
	var window mirrorWindow
	makeDigest := func(i int) (digest [32]byte) {
		binary.BigEndian.PutUint64(digest[:], uint64(i))
		return
	}
	for i := range 65536 {
		if window.duplicate(makeDigest(i), int64(i+1), 100000, false) {
			t.Fatal("独立报文被移除")
		}
	}
	if !window.duplicate(makeDigest(0), 66000, 100000, false) ||
		window.duplicate(makeDigest(0), 68000, 100000, true) {
		t.Fatal("高包速时丢失窗口或错误删除保护报文")
	}
	if window.duplicate(makeDigest(0), 100002, 100000, false) ||
		window.duplicate(makeDigest(0), 100001, 100000, false) {
		t.Fatal("数据窗口被重复包续期或乱序包被移除")
	}
	for i := 65536; i < maxMirrorEntries+65536; i++ {
		window.duplicate(makeDigest(i), 100003, 200000, false)
	}
	if len(window.ring) != maxMirrorEntries || window.count != maxMirrorEntries ||
		window.duplicate(makeDigest(1), 100004, 200000, false) {
		t.Fatal("有界缓存超额或删除了已淘汰的历史包")
	}
}
