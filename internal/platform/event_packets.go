package platform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/kkx600/StarBeacon/internal/assessment"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
)

// 事件类来源的暂存上限，覆盖一次会话抽取和拼包。
const eventPacketBytes = 24 << 20

var errNoEventPackets = errors.New("没有找到这条记录对应的原包，记录自身也没有携带通信内容。刚产生的记录请过几分钟再试")

// eventPackets 是一条告警或流量记录中可用于还原会话的部分。
type eventPackets struct {
	Source      netip.AddrPort
	Destination netip.AddrPort
	Transport   string
	Protocol    string
	At          time.Time
	FlowStart   time.Time
	// ToClient 表示记录的来源一侧是服务端。
	ToClient bool
	Stream   bool
	Payload  []byte
	Packet   []byte
	// Rule、RuleRevision 与 Path 用于在会话中找到告警所指的内容。
	Rule         string
	RuleRevision string
	Path         string
}

func readEventPackets(event model.Alert) (out eventPackets, err error) {
	var raw struct {
		Proto     string `json:"proto"`
		Direction string `json:"direction"`
		Stream    int    `json:"stream"`
		Payload   string `json:"payload"`
		Packet    string `json:"packet"`
		HTTP      struct {
			URL string `json:"url"`
		} `json:"http"`
		Flow struct {
			Start string `json:"start"`
		} `json:"flow"`
	}
	// 设备告警等记录不是引擎事件，没有这些字段。
	_ = json.Unmarshal([]byte(event.Event.Original), &raw)
	out = eventPackets{Transport: strings.ToLower(event.Network.Transport), Protocol: event.Network.Protocol, At: event.Timestamp, ToClient: raw.Direction == "to_client", Stream: raw.Stream == 1,
		Rule: event.Rule.ID, RuleRevision: event.Rule.Revision, Path: raw.HTTP.URL}
	if source, parseErr := netip.ParseAddr(event.Source.IP); parseErr == nil {
		out.Source = netip.AddrPortFrom(source.Unmap(), event.Source.Port)
	}
	if destination, parseErr := netip.ParseAddr(event.Destination.IP); parseErr == nil {
		out.Destination = netip.AddrPortFrom(destination.Unmap(), event.Destination.Port)
	}
	if out.Payload, err = base64.StdEncoding.DecodeString(raw.Payload); err != nil {
		return out, assessment.ErrInput
	}
	if out.Packet, err = base64.StdEncoding.DecodeString(raw.Packet); err != nil {
		return out, assessment.ErrInput
	}
	for _, layout := range []string{"2006-01-02T15:04:05.999999-0700", time.RFC3339Nano} {
		if start, err := time.Parse(layout, raw.Flow.Start); err == nil {
			out.FlowStart = start
			break
		}
	}
	return out, nil
}

func (e eventPackets) session() bool {
	return e.Source.IsValid() && e.Destination.IsValid() && (e.Transport == "tcp" || e.Transport == "udp")
}

// server 返回服务端一侧的端口。
func (e eventPackets) server() uint16 {
	if e.ToClient {
		return e.Source.Port()
	}
	return e.Destination.Port()
}

// write 用记录自带的内容拼成抓包文件。流式检测命中的内容在载荷里，补上握手后解析器才能按会话处理；
// 其余情况直接使用触发记录的数据包。做法参考 EveBox 的 eve2pcap。
func (e eventPackets) write(target io.Writer) error {
	writer := pcapgo.NewWriterNanos(target)
	if err := writer.WriteFileHeader(packetarchive.SnapLength, layers.LinkTypeEthernet); err != nil {
		return err
	}
	count := 0
	write := func(raw []byte) error {
		count++
		return writer.WritePacket(gopacket.CaptureInfo{Timestamp: e.At.Add(time.Duration(count) * time.Microsecond), CaptureLength: len(raw), Length: len(raw)}, raw)
	}
	if len(e.Packet) >= 14 && (!e.Stream || len(e.Payload) == 0 || !e.session()) {
		return write(e.Packet)
	}
	if len(e.Payload) == 0 || !e.session() {
		return errNoEventPackets
	}
	next := map[bool]uint32{}
	send := func(reverse bool, flags layers.TCP, payload []byte) error {
		from, to := e.Source, e.Destination
		if reverse {
			from, to = to, from
		}
		ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		protocol := layers.IPProtocolTCP
		if e.Transport == "udp" {
			protocol = layers.IPProtocolUDP
		}
		var network interface {
			gopacket.NetworkLayer
			gopacket.SerializableLayer
		} = &layers.IPv4{Version: 4, TTL: 64, Protocol: protocol, SrcIP: from.Addr().AsSlice(), DstIP: to.Addr().AsSlice()}
		if from.Addr().Is6() {
			ethernet.EthernetType = layers.EthernetTypeIPv6
			network = &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: protocol, SrcIP: from.Addr().AsSlice(), DstIP: to.Addr().AsSlice()}
		}
		var transport gopacket.SerializableLayer
		if protocol == layers.IPProtocolUDP {
			datagram := &layers.UDP{SrcPort: layers.UDPPort(from.Port()), DstPort: layers.UDPPort(to.Port())}
			_ = datagram.SetNetworkLayerForChecksum(network)
			transport = datagram
		} else {
			flags.SrcPort, flags.DstPort = layers.TCPPort(from.Port()), layers.TCPPort(to.Port())
			flags.Seq, flags.Window = next[reverse], 65535
			if flags.ACK {
				flags.Ack = next[!reverse]
			}
			_ = flags.SetNetworkLayerForChecksum(network)
			transport = &flags
			next[reverse] += uint32(len(payload))
			if flags.SYN {
				next[reverse]++
			}
		}
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, network, transport, gopacket.Payload(payload)); err != nil {
			return err
		}
		return write(buffer.Bytes())
	}
	if e.Transport == "tcp" {
		client := e.ToClient
		for _, step := range []struct {
			reverse bool
			flags   layers.TCP
		}{{client, layers.TCP{SYN: true}}, {!client, layers.TCP{SYN: true, ACK: true}}, {client, layers.TCP{ACK: true}}} {
			if err := send(step.reverse, step.flags, nil); err != nil {
				return err
			}
		}
	}
	for rest := e.Payload; len(rest) > 0; {
		size := min(len(rest), 1400)
		if e.Transport == "udp" {
			size = min(len(rest), 65000)
		}
		if err := send(false, layers.TCP{ACK: true, PSH: true}, rest[:size]); err != nil {
			return err
		}
		rest = rest[size:]
	}
	return nil
}

// eventBrowseInput 准备一条告警或流量记录的会话。优先从原包归档中取出同一五元组的报文，没有时使用记录自带的内容。
func (a *API) eventBrowseInput(ctx context.Context, u model.Principal, kind, id, digest string) (packetanalysis.BrowseInput, eventPackets, error) {
	var input packetanalysis.BrowseInput
	if a.ES == nil {
		return input, eventPackets{}, packetanalysis.ErrIsolation
	}
	stream := map[string]string{"alert": "alerts", "record": "context"}[kind]
	event, err := a.ES.ReadEventSource(ctx, u.TenantID, stream, id, digest)
	if err != nil {
		return input, eventPackets{}, err
	}
	packets, err := readEventPackets(event)
	if err != nil {
		return input, packets, err
	}
	version, count, err := a.DB.TLSKeyState(ctx, u.TenantID)
	if err != nil {
		return input, packets, err
	}
	var archives []string
	if packets.session() && a.Packets != nil {
		from := packets.At.Add(-10 * time.Minute)
		if packets.FlowStart.After(from) {
			from = packets.FlowStart
		}
		if archives, err = a.DB.PacketArchivesAround(ctx, u, event.SensorID, from, packets.At); err != nil {
			return input, packets, err
		}
	}
	origin := &packetanalysis.BrowseOrigin{Kind: "event"}
	// 归档可能晚于记录到达，编号写入会话标识，上传后重新打开即可取得完整内容。
	input = packetanalysis.BrowseInput{Key: strings.Join([]string{u.TenantID, kind, id, digest, version, strings.Join(archives, ",")}, "/"), Bytes: eventPacketBytes, Origin: origin}
	if version != "" && a.Vault != nil {
		input.Keys = func(ctx context.Context) ([]byte, error) { return a.DB.TLSKeys(ctx, u.TenantID, a.Vault) }
		input.KeyCount = count
	}
	if name := packetanalysis.DecodeHint(packets.Protocol, packets.Transport); name != "" && packets.server() != 0 {
		input.Ports = map[string]uint16{name: packets.server()}
	}
	input.Stage = func(ctx context.Context, file *os.File) error {
		capture := packetarchive.FlowCapture{A: packets.Source, B: packets.Destination, Transport: packets.Transport, At: packets.At}
		for _, archive := range archives {
			found, err := a.readFlowCapture(ctx, u, archive, &capture)
			if err != nil {
				return err
			}
			if found {
				origin.Archives = append(origin.Archives, archive)
			}
		}
		if capture.Empty() {
			return packets.write(file)
		}
		origin.Kind, origin.Limited = "archive", capture.Limited
		return capture.Write(file)
	}
	return input, packets, nil
}

// readFlowCapture 只读取归档中与该会话有关的数据块，不下载整份原包。
func (a *API) readFlowCapture(ctx context.Context, u model.Principal, id string, capture *packetarchive.FlowCapture) (found bool, err error) {
	err = a.DB.WithPacketFlowIndexes(ctx, u, []string{id}, func(rows []store.PacketArchive, save func(string, packetarchive.IndexRecord) error) error {
		row := rows[0]
		object := row.ReadObject()
		source := object.Source(a.Packets, a.ColdPackets)
		manifest := row.Manifest
		manifest.Encoding = object.Encoding
		input := packetarchive.SessionInput{Manifest: row.Manifest, ObjectVersion: object.Version, Range: source}
		if object.Cold {
			input.ReadEncoding = &object.Encoding
		}
		if row.Manifest.Encoding.Schema == packetarchive.PackedSchema {
			index, err := packetarchive.ResolveSegmentIndex(ctx, row.Index, manifest, source, a.PacketStaging, func(rebuilt packetarchive.IndexRecord) error { return save(id, rebuilt) })
			if err != nil {
				return err
			}
			input.Index = &index
		} else {
			release, err := packetarchive.ReserveStaging(a.PacketStaging, manifest.Encoding.RawBytes)
			if err != nil {
				return err
			}
			defer release()
			file, err := packetarchive.StageSessionSource(ctx, a.PacketStaging, manifest, source)
			if err != nil {
				return err
			}
			defer os.Remove(file.Name())
			defer file.Close()
			input.File = file
		}
		var err error
		found, err = capture.Read(ctx, input)
		return err
	})
	return found, err
}
