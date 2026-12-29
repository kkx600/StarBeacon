package packetarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"github.com/klauspost/compress/zstd"
)

const coldWindowBytes = 4 << 20

// ColdMatches 要求冷对象的每帧原始坐标和字节摘要与上传凭证完全一致。
func (warm Encoding) ColdMatches(cold Encoding) bool {
	if warm.Schema != cold.Schema || warm.FrameBytes != cold.FrameBytes || warm.RawBytes != cold.RawBytes ||
		warm.RawSHA256 != cold.RawSHA256 || len(warm.Frames) != len(cold.Frames) || cold.Level != ColdLevel || cold.Validate() != nil {
		return false
	}
	for i, frame := range warm.Frames {
		target := cold.Frames[i]
		if frame.RawOffset != target.RawOffset || frame.RawLength != target.RawLength || frame.RawSHA256 != target.RawSHA256 {
			return false
		}
	}
	return true
}

// RecompressCold 逐帧计算新制品。保留原始字节和分段索引使用的帧边界。
func RecompressCold(ctx context.Context, target io.Writer, source RangeSource, warm Encoding) (Encoding, error) {
	var result Encoding
	if target == nil || source == nil || warm.Validate() != nil {
		return result, ErrIntegrity
	}
	decoder, err := frameDecoder(warm)
	if err != nil {
		return result, err
	}
	if decoder != nil {
		defer decoder.Close()
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(9)), zstd.WithEncoderConcurrency(1),
		zstd.WithWindowSize(coldWindowBytes), zstd.WithEncoderCRC(true))
	if err != nil {
		return result, err
	}
	defer encoder.Close()
	result = Encoding{Schema: warm.Schema, FrameBytes: warm.FrameBytes, RawBytes: warm.RawBytes,
		RawSHA256: warm.RawSHA256, Codec: "zstd", Implementation: CodecVersion, Level: ColdLevel, Frames: make([]Frame, 0, len(warm.Frames))}
	rawHash, sourceHash, targetHash := sha256.New(), sha256.New(), sha256.New()
	var encoded []byte
	var buffer frameBuffer
	for _, frame := range warm.Frames {
		raw, stored, err := readArchiveFrame(ctx, source, frame, warm.frameCodec(frame), decoder, &buffer)
		if err != nil {
			return Encoding{}, err
		}
		encoded = encoder.EncodeAll(raw, encoded[:0])
		body, method := encoded, ""
		if warm.Schema == PackedSchema {
			method = "zstd"
			if len(body) >= len(stored) {
				body, method = stored, frame.Codec
			}
		}
		next := frame
		next.StoredOffset, next.StoredLength, next.StoredSHA256, next.Codec = result.StoredBytes, int64(len(body)), Digest(body), method
		if next.StoredLength+result.StoredBytes > MaxStoredBytes {
			return Encoding{}, ErrLimit
		}
		if _, err := io.Copy(target, bytes.NewReader(body)); err != nil {
			return Encoding{}, err
		}
		_, _ = rawHash.Write(raw)
		_, _ = sourceHash.Write(stored)
		_, _ = targetHash.Write(body)
		result.Frames = append(result.Frames, next)
		result.StoredBytes += next.StoredLength
	}
	result.StoredSHA256 = hex.EncodeToString(targetHash.Sum(nil))
	if hex.EncodeToString(rawHash.Sum(nil)) != warm.RawSHA256 || hex.EncodeToString(sourceHash.Sum(nil)) != warm.StoredSHA256 ||
		!warm.ColdMatches(result) {
		return Encoding{}, ErrIntegrity
	}
	return result, nil
}

func VerifyObjectVersion(ctx context.Context, objects ObjectStorage, key, version string, encoding Encoding) error {
	reader, err := objects.Range(ctx, key, version, 0, encoding.StoredBytes)
	if err != nil {
		return err
	}
	defer reader.Close()
	return verifyStored(ctx, reader, encoding.StoredBytes, encoding.StoredSHA256)
}
