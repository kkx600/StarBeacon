package upgrade

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"

	"github.com/klauspost/compress/zstd"
)

// 差分格式参照 bsdiff：把新文件拆成“与旧文件大致相同的片段”和“新增内容”。前者只存逐字节差值，
// 程序重新编译后大量代码只有地址不同，差值几乎全为零，压缩后很小。
// 与 bsdiff 的区别是用哈希表代替后缀数组查找匹配，生成时内存和耗时都低一个数量级。
const (
	deltaMagic  = "SBDELTA1"
	deltaAnchor = 16
	deltaSlots  = 1 << 23
	// maxDeltaFile 限制单个文件的大小，应用差分时新旧两份内容都在内存中。
	maxDeltaFile = 512 << 20
)

var errDelta = errors.New("差分内容无效")

type anchorTable struct {
	old   []byte
	slots []uint32
}

func anchor(data []byte) uint32 {
	a, b := binary.LittleEndian.Uint64(data), binary.LittleEndian.Uint64(data[8:])
	mixed := (a ^ bits.RotateLeft64(b, 29)) * 0x9e3779b97f4a7c15
	return uint32(mixed>>41) & (deltaSlots - 1)
}

func newAnchorTable(old []byte) anchorTable {
	table := anchorTable{old: old, slots: make([]uint32, deltaSlots)}
	// 每 4 字节取一个锚点；从后向前写入，重复内容保留最靠前的位置。
	for at := (len(old) - deltaAnchor) &^ 3; at >= 0; at -= 4 {
		table.slots[anchor(old[at:])] = uint32(at) + 1
	}
	return table
}

// find 返回新内容开头在旧文件中的一处匹配，长度不足锚点时返回零。
func (t anchorTable) find(next []byte) (length, position int) {
	if len(next) < deltaAnchor || len(t.old) < deltaAnchor {
		return 0, 0
	}
	at := int(t.slots[anchor(next)]) - 1
	if at < 0 {
		return 0, 0
	}
	return matching(t.old[at:], next), at
}

func matching(a, b []byte) int {
	limit := min(len(a), len(b))
	at := 0
	for ; at+8 <= limit; at += 8 {
		if different := binary.LittleEndian.Uint64(a[at:]) ^ binary.LittleEndian.Uint64(b[at:]); different != 0 {
			return at + bits.TrailingZeros64(different)/8
		}
	}
	for ; at < limit && a[at] == b[at]; at++ {
	}
	return at
}

// makeDelta 生成从 old 到 next 的差分。
func makeDelta(old, next []byte) ([]byte, error) {
	if len(old) > maxDeltaFile || len(next) > maxDeltaFile {
		return nil, fmt.Errorf("文件超过差分上限 %d MiB", maxDeltaFile>>20)
	}
	table := newAnchorTable(old)
	var control, extra []byte
	change := make([]byte, 0, len(next))
	same := func(at, offset int) bool {
		return at+offset >= 0 && at+offset < len(old) && old[at+offset] == next[at]
	}
	scan, length, position, lastScan, lastPosition, lastOffset := 0, 0, 0, 0, 0, 0
	for scan < len(next) {
		score := 0
		scan += length
		for counted := scan; scan < len(next); scan++ {
			length, position = table.find(next[scan:])
			for ; counted < scan+length; counted++ {
				if same(counted, lastOffset) {
					score++
				}
			}
			// 与当前对齐方式一样好时沿用，明显更好时才换到新位置。
			if length != 0 && length == score || length > score+8 {
				break
			}
			if counted > scan {
				if same(scan, lastOffset) {
					score--
				}
			} else {
				counted = scan + 1
			}
		}
		if scan < len(next) && length == score {
			continue
		}
		// 从上一片段向后、从新片段向前延伸，允许少量字节不同。
		forward, best, hits := 0, 0, 0
		for at := 0; lastScan+at < scan && lastPosition+at < len(old); {
			if old[lastPosition+at] == next[lastScan+at] {
				hits++
			}
			at++
			if hits*2-at > best*2-forward {
				best, forward = hits, at
			}
		}
		backward := 0
		if scan < len(next) {
			best, hits = 0, 0
			for at := 1; scan >= lastScan+at && position >= at; at++ {
				if old[position-at] == next[scan-at] {
					hits++
				}
				if hits*2-at > best*2-backward {
					best, backward = hits, at
				}
			}
		}
		if overlap := lastScan + forward - (scan - backward); overlap > 0 {
			best, hits, split := 0, 0, 0
			for at := range overlap {
				if next[lastScan+forward-overlap+at] == old[lastPosition+forward-overlap+at] {
					hits++
				}
				if next[scan-backward+at] == old[position-backward+at] {
					hits--
				}
				if hits > best {
					best, split = hits, at+1
				}
			}
			forward += split - overlap
			backward -= split
		}
		for at := range forward {
			change = append(change, next[lastScan+at]-old[lastPosition+at])
		}
		added := next[lastScan+forward : scan-backward]
		extra = append(extra, added...)
		control = binary.AppendUvarint(control, uint64(forward))
		control = binary.AppendUvarint(control, uint64(len(added)))
		control = binary.AppendVarint(control, int64(position-backward)-int64(lastPosition+forward))
		lastScan, lastPosition, lastOffset = scan-backward, position-backward, position-scan
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBestCompression), zstd.WithWindowSize(64<<20), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer encoder.Close()
	out := binary.AppendUvarint([]byte(deltaMagic), uint64(len(next)))
	for _, part := range [][]byte{control, change, extra} {
		packed := encoder.EncodeAll(part, nil)
		out = binary.AppendUvarint(binary.AppendUvarint(out, uint64(len(part))), uint64(len(packed)))
		out = append(out, packed...)
	}
	return out, nil
}

// applyDelta 用旧文件和差分还原新文件。差分来自已验签的包，仍逐项核对边界；结果由调用方核对摘要。
func applyDelta(old, delta []byte, size int64) ([]byte, error) {
	input := bytes.NewReader(delta)
	magic := make([]byte, len(deltaMagic))
	if _, err := io.ReadFull(input, magic); err != nil || string(magic) != deltaMagic {
		return nil, errDelta
	}
	declared, err := binary.ReadUvarint(input)
	if err != nil || int64(declared) != size || size > maxDeltaFile {
		return nil, errDelta
	}
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderMaxWindow(64<<20), zstd.WithDecoderMaxMemory(maxDeltaFile), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	var parts [3][]byte
	for i := range parts {
		plain, err := binary.ReadUvarint(input)
		if err != nil || plain > maxDeltaFile {
			return nil, errDelta
		}
		length, err := binary.ReadUvarint(input)
		if err != nil || length > uint64(input.Len()) {
			return nil, errDelta
		}
		packed := make([]byte, length)
		if _, err = io.ReadFull(input, packed); err != nil {
			return nil, errDelta
		}
		if parts[i], err = decoder.DecodeAll(packed, make([]byte, 0, plain)); err != nil || uint64(len(parts[i])) != plain {
			return nil, errDelta
		}
	}
	if input.Len() != 0 {
		return nil, errDelta
	}
	control, change, extra := bytes.NewReader(parts[0]), parts[1], parts[2]
	out := make([]byte, 0, size)
	position := int64(0)
	for control.Len() > 0 {
		copied, err1 := binary.ReadUvarint(control)
		added, err2 := binary.ReadUvarint(control)
		seek, err3 := binary.ReadVarint(control)
		if err1 != nil || err2 != nil || err3 != nil || copied > uint64(len(change)) || added > uint64(len(extra)) ||
			position < 0 || copied > 0 && uint64(position)+copied > uint64(len(old)) || int64(len(out))+int64(copied)+int64(added) > size {
			return nil, errDelta
		}
		source := old[min(position, int64(len(old))):]
		for i := range copied {
			out = append(out, change[i]+source[i])
		}
		out = append(out, extra[:added]...)
		change, extra = change[copied:], extra[added:]
		position += int64(copied) + seek
	}
	if int64(len(out)) != size || len(change) != 0 || len(extra) != 0 {
		return nil, errDelta
	}
	return out, nil
}
