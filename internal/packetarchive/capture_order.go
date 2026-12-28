package packetarchive

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"io"
	"os"
	"slices"
)

const (
	enhancedPacketBlock = 6
	packetIDOption      = 5
)

type orderedBlock struct {
	id     uint64
	offset int64
	length uint32
}

// WriteCaptureOrder 把按会话聚簇存放的原包恢复为捕获顺序后写入 target，逐包内容和选项不变。
// source 须已通过 ValidateManifestRawFile 核对。
func WriteCaptureOrder(ctx context.Context, source *os.File, target io.Writer) error {
	info, err := source.Stat()
	if err != nil {
		return err
	}
	var leading, packets, trailing []orderedBlock
	reader := bufio.NewReaderSize(io.NewSectionReader(source, 0, info.Size()), 1<<20)
	block := make([]byte, 0, 64<<10)
	for offset := int64(0); offset < info.Size(); {
		if len(packets)%4096 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		header, err := reader.Peek(8)
		if err != nil {
			return ErrIntegrity
		}
		length := binary.LittleEndian.Uint32(header[4:])
		if length < 12 || length%4 != 0 || int64(length) > info.Size()-offset || length > MaxFrameBytes+SnapLength {
			return ErrIntegrity
		}
		block = slices.Grow(block[:0], int(length))[:length]
		if _, err := io.ReadFull(reader, block); err != nil {
			return ErrIntegrity
		}
		item := orderedBlock{offset: offset, length: length}
		if binary.LittleEndian.Uint32(block) == enhancedPacketBlock {
			if item.id = blockPacketID(block); item.id == 0 {
				return ErrIntegrity
			}
			packets = append(packets, item)
		} else {
			// 段首与接口描述写在数据包之前，其后出现的统计写在末尾。
			if len(packets) == 0 {
				leading = append(leading, item)
			} else {
				trailing = append(trailing, item)
			}
		}
		offset += int64(length)
	}
	slices.SortFunc(packets, func(a, b orderedBlock) int { return cmp.Compare(a.id, b.id) })
	writer := bufio.NewWriterSize(target, 1<<20)
	write := func(items []orderedBlock) error {
		for i, item := range items {
			if i%4096 == 0 && ctx.Err() != nil {
				return ctx.Err()
			}
			block = slices.Grow(block[:0], int(item.length))[:item.length]
			if _, err := source.ReadAt(block, item.offset); err != nil {
				return err
			}
			if _, err := writer.Write(block); err != nil {
				return err
			}
		}
		return nil
	}
	for _, items := range [][]orderedBlock{leading, packets, trailing} {
		if err := write(items); err != nil {
			return err
		}
	}
	return writer.Flush()
}

// blockPacketID 读取增强数据包块中的包编号选项，没有或格式不符时返回 0。
func blockPacketID(block []byte) uint64 {
	if len(block) < 32 {
		return 0
	}
	captured := int(binary.LittleEndian.Uint32(block[20:]))
	end := len(block) - 4
	if captured < 0 || captured > end-28 {
		return 0
	}
	for at := 28 + (captured+3)&^3; at+4 <= end; {
		code, size := binary.LittleEndian.Uint16(block[at:]), int(binary.LittleEndian.Uint16(block[at+2:]))
		if at += 4; at+size > end {
			return 0
		}
		if code == packetIDOption && size == 8 {
			return binary.LittleEndian.Uint64(block[at:])
		}
		if code == 0 {
			return 0
		}
		at += (size + 3) &^ 3
	}
	return 0
}
