package replay

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"

	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/net/bpf"
)

const maxSamplePackets = 1_000_000

var ErrNoMatchingPackets = errors.New("所选归档中没有符合条件的数据包")

// Extracted 说明从归档中取出的内容。Limited 为真表示达到样本大小或包数上限，之后的包没有写入。
type Extracted struct {
	Packets int64 `json:"packets"`
	Bytes   int64 `json:"bytes"`
	Limited bool  `json:"limited"`
}

// Extract 从 PCAPNG 归档中按过滤器取出数据包，写成不超过样本上限的 PCAP。
func Extract(ctx context.Context, source io.Reader, filter []bpf.RawInstruction, output *os.File) (Extracted, error) {
	var out Extracted
	var machine *bpf.VM
	if len(filter) > 0 {
		program := make([]bpf.Instruction, len(filter))
		for i, raw := range filter {
			program[i] = raw.Disassemble()
		}
		var err error
		if machine, err = bpf.NewVM(program); err != nil {
			return out, errors.New("过滤条件不能用于离线数据包")
		}
	}
	reader, err := pcapgo.NewNgReader(bufio.NewReaderSize(source, 1<<20), pcapgo.NgReaderOptions{ErrorOnMismatchingLinkType: true})
	if err != nil {
		return out, err
	}
	buffered := bufio.NewWriterSize(output, 1<<20)
	writer := pcapgo.NewWriterNanos(buffered)
	if err = writer.WriteFileHeader(MaxFrameBytes, reader.LinkType()); err != nil {
		return out, err
	}
	out.Bytes = 24
	for {
		if out.Packets%1024 == 0 && ctx.Err() != nil {
			return out, ctx.Err()
		}
		data, ci, err := reader.ZeroCopyReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		if machine != nil {
			if keep, err := machine.Run(data); err != nil || keep == 0 {
				continue
			}
		}
		size := int64(16 + len(data))
		if out.Packets >= maxSamplePackets || out.Bytes+size > MaxSampleBytes {
			out.Limited = true
			break
		}
		if err = writer.WritePacket(ci, data); err != nil {
			return out, err
		}
		out.Packets++
		out.Bytes += size
	}
	if out.Packets == 0 {
		return out, ErrNoMatchingPackets
	}
	return out, buffered.Flush()
}
