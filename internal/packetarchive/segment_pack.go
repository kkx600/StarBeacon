package packetarchive

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"slices"

	"github.com/gopacket/gopacket/pcapgo"
	"github.com/klauspost/compress/zstd"
)

const (
	sectionBlock    = 0x0a0d0d0a
	interfaceBlock  = 1
	statisticsBlock = 5
	packetBlockType = 6
	maxSectionBytes = 8192
)

type segmentBlock struct {
	offset    int64
	size      int
	flow      flowKey
	bytes     uint64
	uncertain bool
}

type segmentBlocks struct {
	header []byte
	end    segmentBlock
}

// 聚簇需要保存每个报文的位置，100 万个报文约占 24 MiB。包数更多的段按捕获顺序流式封帧，照常生成索引。
const maxClusterPackets = 1 << 20

// clusteredPacket 是聚簇时的紧凑记录，会话由 group 对应。
type clusteredPacket struct {
	offset      int64
	size, bytes uint32
	group       int32
	uncertain   bool
}

const segmentReadBytes = MaxFrameBytes

// newSegmentReader 顺序读取整段原包。读取库默认每次只读 4 KiB，大段会产生数十万次系统调用。
func newSegmentReader(source io.Reader, options pcapgo.NgReaderOptions) (*pcapgo.NgReader, error) {
	return pcapgo.NewNgReader(bufio.NewReaderSize(source, segmentReadBytes), options)
}

// 只编排本机记录器产生的单接口 PCAPNG 块。报文块连同原始时间、选项和捕获序号原样移动。
func walkSegmentBlocks(ctx context.Context, file *os.File, c Capture, take func(segmentBlock, []byte) error) (segmentBlocks, error) {
	var out segmentBlocks
	info, err := file.Stat()
	if err != nil {
		return out, err
	}
	size := info.Size()
	if size < 24 || size > MaxSegmentBytes || !info.Mode().IsRegular() {
		return out, ErrIntegrity
	}
	physical := bufio.NewReaderSize(io.NewSectionReader(file, 0, size), segmentReadBytes)
	reader, err := newSegmentReader(io.NewSectionReader(file, 0, size), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return out, err
	}
	var count uint64
	position := int64(0)
	for position < size {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		header, err := physical.Peek(8)
		if err != nil {
			return out, err
		}
		kind, length := binary.LittleEndian.Uint32(header[:4]), int(binary.LittleEndian.Uint32(header[4:]))
		if length < 12 || length%4 != 0 || length > MaxFrameBytes || int64(length) > size-position {
			return out, ErrIntegrity
		}
		block := segmentBlock{offset: position, size: length}
		switch kind {
		case sectionBlock, interfaceBlock:
			if kind == sectionBlock && position != 0 || kind == interfaceBlock && (position == 0 || count > 0 || out.end.size != 0) || len(out.header)+length > maxSectionBytes {
				return out, ErrIntegrity
			}
			before := len(out.header)
			out.header = append(out.header, make([]byte, length)...)
			if _, err = file.ReadAt(out.header[before:], position); err != nil {
				return out, err
			}
		case packetBlockType:
			if len(out.header) == 0 || out.end.size != 0 || count >= c.Packets {
				return out, ErrIntegrity
			}
			raw, _, options, err := reader.ZeroCopyReadPacketDataWithOptions()
			if err != nil {
				return out, err
			}
			flow := retentionFlow(raw, CaptureVLAN(options))
			block.flow, block.bytes, block.uncertain = flow.key, uint64(len(raw)), flow.uncertain
			content, err := physical.Peek(length)
			if err != nil {
				return out, err
			}
			if err = take(block, content); err != nil {
				return out, err
			}
			count++
		case statisticsBlock:
			if position+int64(length) != size || out.end.size != 0 {
				return out, ErrIntegrity
			}
			out.end = block
		default:
			return out, ErrIntegrity
		}
		if _, err = physical.Discard(length); err != nil {
			return out, err
		}
		position += int64(length)
	}
	if len(out.header) == 0 || out.end.size == 0 || count != c.Packets {
		return out, ErrIntegrity
	}
	return out, nil
}

func encodePackedSegment(ctx context.Context, stored io.Writer, raw *os.File, c Capture, sessions []RetentionSession, codec string, cluster bool) (Encoding, SegmentIndex, error) {
	index := Encoding{Schema: PackedSchema, Codec: codec, FrameBytes: MaxFrameBytes, Implementation: "identity", Level: "none", Frames: []Frame{}}
	if codec != "none" && codec != "zstd" {
		return index, SegmentIndex{}, ErrLimit
	}
	builder := newSegmentIndexBuilder(sessions)
	var err error
	var encoder *zstd.Encoder
	if codec == "zstd" {
		encoder, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(3)), zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(MaxFrameBytes), zstd.WithEncoderCRC(true))
		if err != nil {
			return index, SegmentIndex{}, err
		}
		defer encoder.Close()
		index.Implementation, index.Level = CodecVersion, "zstd-3"
	}
	rawHash, storedHash := sha256.New(), sha256.New()
	var compressed []byte
	flush := func(raw []byte) error {
		if len(index.Frames) == MaxFrames {
			return ErrLimit
		}
		body, method := raw, "none"
		if encoder != nil {
			sample := raw[:min(64<<10, len(raw))]
			trial := encoder.EncodeAll(sample, compressed[:0])
			compressed = trial
			if len(trial)*100 <= len(sample)*95 {
				if len(sample) < len(raw) {
					compressed = encoder.EncodeAll(raw, trial[:0])
				}
				if len(compressed) < len(raw) {
					body, method = compressed, "zstd"
				}
			}
		}
		var written error
		var rawDigest, storedDigest string
		hashes := []func(){
			func() { _, written = stored.Write(body) },
			func() { _, _ = rawHash.Write(raw) },
			func() { _, _ = storedHash.Write(body) },
			func() { rawDigest = Digest(raw) },
		}
		if method == "zstd" {
			hashes = append(hashes, func() { storedDigest = Digest(body) })
		}
		parallel(hashes...)
		if written != nil {
			return written
		}
		if method != "zstd" {
			storedDigest = rawDigest
		}
		index.Frames = append(index.Frames, Frame{RawOffset: index.RawBytes, RawLength: int64(len(raw)), StoredOffset: index.StoredBytes, StoredLength: int64(len(body)), RawSHA256: rawDigest, StoredSHA256: storedDigest, Codec: method})
		index.RawBytes += int64(len(raw))
		index.StoredBytes += int64(len(body))
		return nil
	}
	frame := make([]byte, 0, MaxFrameBytes)
	appendPacket := func(block segmentBlock, content []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(frame)+block.size > MaxFrameBytes {
			if err := flush(frame); err != nil {
				return err
			}
			frame = frame[:0]
		}
		frame = append(frame, content...)
		return builder.add(block, len(index.Frames))
	}

	// 聚簇列表按固定的报文预算分配。大段直接编排，避免内存随段大小增长。
	// 清单列出的会话在前，未列出的集中在末尾，查找任一会话都只需读取少量数据块。
	var ordered []clusteredPacket
	groups := make(map[flowKey]int32)
	listed, omitted := []flowKey{{}}, []flowKey{}
	if cluster {
		ordered = make([]clusteredPacket, 0, c.Packets)
	}
	blocks, err := walkSegmentBlocks(ctx, raw, c, func(block segmentBlock, content []byte) error {
		if cluster {
			packet := clusteredPacket{offset: block.offset, size: uint32(block.size), bytes: uint32(block.bytes), uncertain: block.uncertain}
			if block.flow.A.IsValid() {
				group, exists := groups[block.flow]
				if !exists {
					if builder.lists(block.flow) {
						group = int32(len(listed))
						listed = append(listed, block.flow)
					} else {
						omitted = append(omitted, block.flow)
						group = -int32(len(omitted))
					}
					groups[block.flow] = group
				}
				packet.group = group
			}
			ordered = append(ordered, packet)
			return nil
		}
		if len(index.Frames) == 0 {
			header := make([]byte, block.offset)
			if _, err := raw.ReadAt(header, 0); err != nil {
				return err
			}
			if err := flush(header); err != nil {
				return err
			}
		}
		return appendPacket(block, content)
	})
	if err != nil {
		return index, SegmentIndex{}, err
	}
	if len(index.Frames) == 0 {
		if err = flush(blocks.header); err != nil {
			return index, SegmentIndex{}, err
		}
	}
	if cluster {
		slices.SortStableFunc(ordered, func(a, b clusteredPacket) int {
			// 未列出的会话用负数编号，按无符号数比较时排在最后。
			return cmp.Compare(uint32(a.group), uint32(b.group))
		})
		run := make([]byte, 0, MaxFrameBytes)
		for first := 0; first < len(ordered); {
			// 同一会话的报文在原文件中常常相邻，合并读取。
			size, last := int(ordered[first].size), first+1
			for last < len(ordered) && ordered[last].offset == ordered[last-1].offset+int64(ordered[last-1].size) && size+int(ordered[last].size) <= cap(run) {
				size += int(ordered[last].size)
				last++
			}
			run = run[:size]
			if _, err = raw.ReadAt(run, ordered[first].offset); err != nil {
				return index, SegmentIndex{}, err
			}
			content := run
			for _, packet := range ordered[first:last] {
				block := segmentBlock{offset: packet.offset, size: int(packet.size), bytes: uint64(packet.bytes), uncertain: packet.uncertain}
				if packet.group >= 0 {
					block.flow = listed[packet.group]
				} else {
					block.flow = omitted[-packet.group-1]
				}
				if err = appendPacket(block, content[:block.size]); err != nil {
					return index, SegmentIndex{}, err
				}
				content = content[block.size:]
			}
			first = last
		}
	}
	if len(frame) != 0 {
		if err = flush(frame); err != nil {
			return index, SegmentIndex{}, err
		}
	}
	frame = frame[:blocks.end.size]
	if _, err = raw.ReadAt(frame, blocks.end.offset); err != nil {
		return index, SegmentIndex{}, err
	}
	if err = flush(frame); err != nil {
		return index, SegmentIndex{}, err
	}
	index.RawSHA256, index.StoredSHA256 = hex.EncodeToString(rawHash.Sum(nil)), hex.EncodeToString(storedHash.Sum(nil))
	if err = index.Validate(); err != nil {
		return index, SegmentIndex{}, err
	}
	directory, err := builder.finish(blocks.header, c, index, sessions)
	return index, directory, err
}
