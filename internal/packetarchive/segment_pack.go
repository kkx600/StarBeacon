package packetarchive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"sort"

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
	group     int
	bytes     uint64
	uncertain bool
}

type segmentBlocks struct {
	header []byte
	end    segmentBlock
}

// 聚簇需要保存报文位置。高包数的段按捕获顺序流式封帧，照常生成索引。
const maxClusterPackets = 128 * 1024

// 只编排本机记录器产生的单接口 PCAPNG 块。报文块连同原始时间、选项和捕获序号原样移动。
func walkSegmentBlocks(ctx context.Context, file *os.File, c Capture, take func(segmentBlock) error) (segmentBlocks, error) {
	var out segmentBlocks
	info, err := file.Stat()
	if err != nil {
		return out, err
	}
	size := info.Size()
	if size < 24 || size > MaxSegmentBytes || !info.Mode().IsRegular() {
		return out, ErrIntegrity
	}
	physical := bufio.NewReader(io.NewSectionReader(file, 0, size))
	reader, err := pcapgo.NewNgReader(io.NewSectionReader(file, 0, size), pcapgo.DefaultNgReaderOptions)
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
			if err = take(block); err != nil {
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
		if _, err := io.Copy(stored, bytes.NewReader(body)); err != nil {
			return err
		}
		_, _ = rawHash.Write(raw)
		_, _ = storedHash.Write(body)
		index.Frames = append(index.Frames, Frame{RawOffset: index.RawBytes, RawLength: int64(len(raw)), StoredOffset: index.StoredBytes, StoredLength: int64(len(body)), RawSHA256: Digest(raw), StoredSHA256: Digest(body), Codec: method})
		index.RawBytes += int64(len(raw))
		index.StoredBytes += int64(len(body))
		return nil
	}
	frame := make([]byte, 0, MaxFrameBytes)
	appendPacket := func(block segmentBlock) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(frame)+block.size > MaxFrameBytes {
			if err := flush(frame); err != nil {
				return err
			}
			frame = frame[:0]
		}
		used := len(frame)
		frame = frame[:used+block.size]
		if _, err := raw.ReadAt(frame[used:], block.offset); err != nil {
			return err
		}
		return builder.add(block, len(index.Frames))
	}

	// 聚簇列表按固定的报文预算分配。大段直接编排，避免内存随段大小增长。
	var ordered []segmentBlock
	groups := make(map[flowKey]int)
	if cluster {
		ordered = make([]segmentBlock, 0, c.Packets)
	}
	blocks, err := walkSegmentBlocks(ctx, raw, c, func(block segmentBlock) error {
		if cluster {
			if block.flow.A.IsValid() {
				group, exists := groups[block.flow]
				if !exists {
					group = len(groups) + 1
					groups[block.flow] = group
				}
				block.group = group
			}
			ordered = append(ordered, block)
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
		return appendPacket(block)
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
		sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].group < ordered[j].group })
		for _, block := range ordered {
			if err = appendPacket(block); err != nil {
				return index, SegmentIndex{}, err
			}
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
