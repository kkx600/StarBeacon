package packetarchive

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

const (
	maxFlowCaptureBytes   = 8 << 20
	maxFlowCapturePackets = 20_000
)

var errFlowCaptureFull = errors.New("会话内容已取够")

// FlowCapture 汇集同一双向五元组在多份归档中的报文，供还原某一时刻前后的通信内容。
type FlowCapture struct {
	A, B      netip.AddrPort
	Transport string
	// At 是需要还原的时刻。内容过多时舍弃离它较远的部分，并置 Limited。
	At      time.Time
	Limited bool

	packets []retrievedPacket
	bytes   int
}

// Read 从一份归档中取出匹配的报文，不区分 VLAN。返回这份归档中是否有匹配内容。
func (f *FlowCapture) Read(ctx context.Context, input SessionInput) (bool, error) {
	before := len(f.packets)
	key, _ := orderedFlow(f.A, f.B, f.Transport, "")
	visit := func(raw []byte, info gopacket.CaptureInfo, options pcapgo.NgPacketOptions) error {
		flow := retentionFlow(raw, CaptureVLAN(options)).key
		if flow.A != key.A || flow.B != key.B || flow.Transport != key.Transport || options.PacketID == nil {
			return nil
		}
		return f.keep(retainPacket(raw, info, options))
	}
	err := error(nil)
	if input.Manifest.Encoding.Schema == PackedSchema {
		if input.Index == nil || !input.Index.valid(input.Manifest) {
			return false, ErrIntegrity
		}
		// 同一五元组可能出现在多个 VLAN 中，各自有一条索引；没有列入索引的会话在未归类的帧里查找。
		keys := []flowKey{key}
		for _, flow := range input.Index.Flows {
			if flow.A == key.A && flow.B == key.B && flow.Transport == key.Transport && flow.VLAN != "" {
				keys = append(keys, flow.flowKey)
			}
		}
		budget := MaxSessionInputBytes
		for _, item := range keys {
			if err = walkIndexedFlow(ctx, input, item, &budget, visit); err != nil {
				break
			}
		}
	} else {
		if input.File == nil {
			return false, ErrIntegrity
		}
		if _, err = input.File.Seek(0, io.SeekStart); err != nil {
			return false, err
		}
		var reader *pcapgo.NgReader
		if reader, err = newSegmentReader(input.File, pcapgo.DefaultNgReaderOptions); err == nil {
			err = walkArchivePackets(ctx, reader, visit)
		}
	}
	if errors.Is(err, errFlowCaptureFull) {
		err = nil
	}
	return len(f.packets) != before || f.Limited, err
}

func (f *FlowCapture) keep(packet retrievedPacket) error {
	f.packets, f.bytes = append(f.packets, packet), f.bytes+len(packet.raw)
	if f.bytes <= maxFlowCaptureBytes && len(f.packets) <= maxFlowCapturePackets {
		return nil
	}
	f.Limited = true
	if packet.info.Timestamp.After(f.At) {
		return errFlowCaptureFull
	}
	// 尚未到达所需时刻，去掉较早的一半。
	drop := len(f.packets) / 2
	for _, old := range f.packets[:drop] {
		f.bytes -= len(old.raw)
	}
	f.packets = slices.Delete(f.packets, 0, drop)
	return nil
}

func (f *FlowCapture) Empty() bool { return len(f.packets) == 0 }

// Write 按捕获时间输出为一份 PCAPNG。同一报文出现在多个 VLAN 索引中时只写一次。
func (f *FlowCapture) Write(target io.Writer) error {
	if f.Empty() {
		return ErrPacketNotFound
	}
	slices.SortStableFunc(f.packets, func(a, b retrievedPacket) int { return a.info.Timestamp.Compare(b.info.Timestamp) })
	writer, err := pcapgo.NewNgWriterInterface(target, pcapgo.NgInterface{LinkType: layers.LinkTypeEthernet, SnapLength: SnapLength, TimestampResolution: 9}, pcapgo.NgWriterOptions{})
	if err != nil {
		return err
	}
	for i, packet := range f.packets {
		if i > 0 && packet.info.Timestamp.Equal(f.packets[i-1].info.Timestamp) && *packet.options.PacketID == *f.packets[i-1].options.PacketID {
			continue
		}
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: packet.info.Timestamp, CaptureLength: len(packet.raw), Length: packet.info.Length}, packet.raw); err != nil {
			return err
		}
	}
	return writer.Flush()
}
