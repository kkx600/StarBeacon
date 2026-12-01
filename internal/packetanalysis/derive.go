package packetanalysis

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
)

const MaxDerivedBytes = 4 << 20

var ErrDerivation = errors.New("派生范围、脱敏选区或 gzip 内容无效")

type ByteRange struct {
	Offset int `json:"offset"`
	Length int `json:"length"`
}

type DerivationRequest struct {
	Input ByteRange   `json:"input"`
	Kind  string      `json:"kind"`
	Masks []ByteRange `json:"masks,omitempty"`
}

type DerivationRecord struct {
	Version      string            `json:"version"`
	Request      DerivationRequest `json:"transform"`
	PacketSHA256 string            `json:"packet_sha256"`
	InputSHA256  string            `json:"input_sha256"`
	OutputSHA256 string            `json:"output_sha256"`
	OutputBytes  int               `json:"output_bytes"`
}

func (r ByteRange) within(size int) bool {
	return r.Offset >= 0 && r.Length > 0 && r.Offset <= size && r.Length <= size-r.Offset
}

func Derive(raw []byte, r DerivationRequest) (output []byte, record DerivationRecord, err error) {
	if !r.Input.within(len(raw)) || r.Input.Length > 1<<20 {
		return nil, record, ErrDerivation
	}
	input := raw[r.Input.Offset : r.Input.Offset+r.Input.Length]
	switch r.Kind {
	case "gzip":
		if len(r.Masks) != 0 {
			return nil, record, ErrDerivation
		}
		reader := bytes.NewReader(input)
		z, err := gzip.NewReader(reader)
		if err != nil {
			return nil, record, ErrDerivation
		}
		defer z.Close()
		z.Multistream(false)
		limit := int64(min(MaxDerivedBytes, len(input)*64))
		output, err = io.ReadAll(io.LimitReader(z, limit+1))
		if int64(len(output)) > limit {
			return nil, record, ErrOutputLimit
		}
		if err != nil || reader.Len() != 0 {
			return nil, record, ErrDerivation
		}
	case "redact":
		if len(r.Masks) < 1 || len(r.Masks) > 32 {
			return nil, record, ErrDerivation
		}
		var end int
		output = bytes.Clone(input)
		for _, mask := range r.Masks {
			if !mask.within(len(input)) || mask.Offset < end {
				return nil, record, ErrDerivation
			}
			end = mask.Offset + mask.Length
			for i := mask.Offset; i < end; i++ {
				output[i] = '*'
			}
		}
	default:
		return nil, record, ErrDerivation
	}
	record = DerivationRecord{Version: "packet-derivation.v1", Request: r, PacketSHA256: digest(raw),
		InputSHA256: digest(input), OutputSHA256: digest(output), OutputBytes: len(output)}
	return output, record, nil
}
