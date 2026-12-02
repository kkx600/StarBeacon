package packetanalysis

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/replay"
)

const MaxInputPackets = 10_000_000

var ErrCapture = errors.New("解析结果无法对应冻结捕获文件中的原始数据包")

type Frame struct {
	Ordinal       uint32     `json:"ordinal"`
	Original      string     `json:"original_ordinal"`
	Section       int        `json:"section_id"`
	Interface     int        `json:"interface_id"`
	InterfaceName string     `json:"interface_name,omitempty"`
	LinkType      uint16     `json:"linktype"`
	RecordOffset  string     `json:"record_offset"`
	DataOffset    string     `json:"data_offset"`
	Captured      uint32     `json:"captured_length"`
	OriginalBytes uint32     `json:"original_length"`
	SHA256        string     `json:"packet_sha256"`
	CapturedAt    *time.Time `json:"captured_at"`
	TimeSource    string     `json:"timestamp_source"`
	Ticks         string     `json:"timestamp_ticks,omitempty"`
	Resolution    string     `json:"timestamp_resolution,omitempty"`
	OffsetSeconds string     `json:"timestamp_offset_seconds,omitempty"`
	Direction     string     `json:"observed_direction"`
	RXAt          *time.Time `json:"rx_at"`
	TXAt          *time.Time `json:"tx_at"`
	vlanOffload   *uint16
}

type CaptureReader struct {
	pcap         *pcapgo.Reader
	ng           *pcapgo.NgReader
	raw          *bufio.Reader
	order        binary.ByteOrder
	section      int
	recordOffset int64
	ordinal      uint32
	archive      bool
}

func OpenCapture(ctx context.Context, file *os.File, archive bool) (out *CaptureReader, err error) {
	defer func() {
		if recover() != nil {
			out, err = nil, ErrCapture
		}
	}()
	if file == nil {
		return nil, ErrCapture
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxInputBytes || info.Size() < 24 {
		return nil, ErrCapture
	}
	var magic [4]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil {
		return nil, ErrCapture
	}
	source := io.NewSectionReader(file, 0, info.Size())
	r := &CaptureReader{section: -1, archive: archive}
	if binary.BigEndian.Uint32(magic[:]) == 0x0a0d0d0a {
		if err := replay.CheckPCAPNGBounds(ctx, file, info.Size(), MaxInputPackets+4096); err != nil {
			return nil, err
		}
		r.ng, err = pcapgo.NewNgReader(source, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		r.raw = newCaptureBlockReader(file, info.Size())
	} else {
		r.pcap, err = pcapgo.NewReader(source)
		if err == nil && r.pcap.Snaplen() > replay.MaxFrameBytes {
			return nil, ErrCapture
		}
		r.section, r.recordOffset = 0, 24
	}
	if err != nil {
		return nil, ErrCapture
	}
	return r, nil
}

// Match 按 TShark 读取输入的物理顺序逐包前进，并交叉核对帧长与时间。
func (r *CaptureReader) Match(ctx context.Context, packet Packet) (Frame, []byte, error) {
	frame, data, err := r.readOrdinal(ctx, packet.Ordinal)
	if err != nil {
		return Frame{}, nil, err
	}
	if packet.CapturedLength != frame.Captured || packet.OriginalLength != frame.OriginalBytes ||
		(frame.CapturedAt != nil && packet.EngineCapturedAt != nil && !frame.CapturedAt.Equal(*packet.EngineCapturedAt)) {
		return Frame{}, nil, ErrCapture
	}
	return frame, data, nil
}

func (r *CaptureReader) readOrdinal(ctx context.Context, ordinal uint32) (Frame, []byte, error) {
	if ordinal <= r.ordinal || ordinal > MaxInputPackets {
		return Frame{}, nil, ErrCapture
	}
	for {
		if err := ctx.Err(); err != nil {
			return Frame{}, nil, err
		}
		frame, data, err := r.next()
		if err != nil {
			return Frame{}, nil, errors.Join(ErrCapture, err)
		}
		r.ordinal++
		if ordinal != r.ordinal {
			continue
		}
		frame.Ordinal = r.ordinal
		if frame.Original == "" {
			frame.Original = strconv.FormatUint(uint64(r.ordinal), 10)
		}
		digest := sha256.Sum256(data)
		frame.SHA256 = hex.EncodeToString(digest[:])
		return frame, data, nil
	}
}

func (r *CaptureReader) next() (frame Frame, data []byte, err error) {
	defer func() {
		if recover() != nil {
			frame, data, err = Frame{}, nil, ErrCapture
		}
	}()
	var ci gopacket.CaptureInfo
	frame.Direction = "unknown"
	if r.ng == nil {
		data, ci, err = r.pcap.ZeroCopyReadPacketData()
		if err != nil {
			return Frame{}, nil, err
		}
		frame.LinkType = uint16(r.pcap.LinkType())
		frame.TimeSource, frame.Resolution = "pcap", resolution(r.pcap.Resolution())
		frame.RecordOffset = strconv.FormatInt(r.recordOffset, 10)
		frame.DataOffset = strconv.FormatInt(r.recordOffset+16, 10)
		r.recordOffset += 16 + int64(ci.CaptureLength)
	} else {
		locator, e := r.nextPacketBlock()
		if e != nil {
			return Frame{}, nil, e
		}
		var options pcapgo.NgPacketOptions
		data, ci, options, err = r.ng.ZeroCopyReadPacketDataWithOptions()
		if err != nil {
			return Frame{}, nil, err
		}
		iface, e := r.ng.Interface(ci.InterfaceIndex)
		if e != nil || ci.InterfaceIndex != locator.interfaceID {
			return Frame{}, nil, ErrCapture
		}
		frame.LinkType, frame.InterfaceName = uint16(iface.LinkType), iface.Name
		frame.RecordOffset, frame.DataOffset = strconv.FormatInt(locator.record, 10), strconv.FormatInt(locator.data, 10)
		frame.TimeSource = "unavailable"
		if locator.hasTime {
			frame.TimeSource, frame.Resolution = "pcapng", resolution(iface.Resolution())
			frame.Ticks, frame.OffsetSeconds = strconv.FormatUint(locator.ticks, 10), strconv.FormatInt(int64(iface.TimestampOffset), 10)
		}
		if r.archive {
			if options.PacketID == nil || *options.PacketID == 0 {
				return Frame{}, nil, ErrCapture
			}
			frame.Original = strconv.FormatUint(*options.PacketID, 10)
			frame.vlanOffload = packetarchive.CaptureVLAN(options)
		}
		if options.Flags != nil {
			switch options.Flags.Direction {
			case pcapgo.NgEpbFlagDirectionInbound:
				frame.Direction = "inbound"
			case pcapgo.NgEpbFlagDirectionOutbound:
				frame.Direction = "outbound"
			}
		}
	}
	if ci.CaptureLength != len(data) || ci.Length < ci.CaptureLength || ci.CaptureLength > replay.MaxFrameBytes {
		return Frame{}, nil, ErrCapture
	}
	if frame.TimeSource != "unavailable" {
		stamp := ci.Timestamp.UTC()
		frame.CapturedAt = &stamp
	}
	frame.Section, frame.Interface = r.section, ci.InterfaceIndex
	frame.Captured, frame.OriginalBytes = uint32(ci.CaptureLength), uint32(ci.Length)
	return frame, data, nil
}

type packetBlock struct {
	record, data int64
	ticks        uint64
	interfaceID  int
	hasTime      bool
}

type captureBlock struct {
	kind          uint32
	start, length int64
	packet        packetBlock
}

func (b captureBlock) isPacket() bool {
	return b.packet.data != 0
}

func newCaptureBlockReader(file *os.File, size int64) *bufio.Reader {
	return bufio.NewReaderSize(io.NewSectionReader(file, 0, size), 64<<10)
}

// 结构与长度已经过 CheckPCAPNGBounds。这个游标保留原始定位，容器和包字节仍由 pcapgo 读取。
func (r *CaptureReader) nextPacketBlock() (packetBlock, error) {
	for {
		block, err := r.nextBlock()
		if err != nil {
			return packetBlock{}, err
		}
		if block.isPacket() {
			return block.packet, nil
		}
	}
}

func (r *CaptureReader) nextBlock() (captureBlock, error) {
	header, err := r.raw.Peek(12)
	if err != nil {
		return captureBlock{}, err
	}
	if binary.BigEndian.Uint32(header[:4]) == 0x0a0d0d0a {
		r.section++
		r.order = binary.BigEndian
		if binary.BigEndian.Uint32(header[8:12]) == 0x4d3c2b1a {
			r.order = binary.LittleEndian
		}
	}
	if r.order == nil {
		return captureBlock{}, ErrCapture
	}
	kind, length := r.order.Uint32(header[:4]), int(r.order.Uint32(header[4:8]))
	if length < 12 || length > replay.MaxFrameBytes+4096 {
		return captureBlock{}, ErrCapture
	}
	loc := packetBlock{record: r.recordOffset}
	switch kind {
	case 2, 6:
		header, err = r.raw.Peek(28)
		if err != nil {
			return captureBlock{}, err
		}
		loc.hasTime, loc.data = true, r.recordOffset+28
		loc.ticks = uint64(r.order.Uint32(header[12:16]))<<32 | uint64(r.order.Uint32(header[16:20]))
		loc.interfaceID = int(r.order.Uint32(header[8:12]))
		if kind == 2 {
			loc.interfaceID = int(r.order.Uint16(header[8:10]))
		}
	case 3:
		loc.data = r.recordOffset + 12
	}
	if _, err := r.raw.Discard(length); err != nil {
		return captureBlock{}, err
	}
	r.recordOffset += int64(length)
	return captureBlock{kind: kind, start: loc.record, length: int64(length), packet: loc}, nil
}

func resolution(value gopacket.TimestampResolution) string {
	return strconv.Itoa(value.Base) + "^" + strconv.Itoa(value.Exponent)
}
