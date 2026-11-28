package packetarchive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"
)

func TestColdRecompressionVerifiesEveryFrameAndKeepsRawLayout(t *testing.T) {
	ctx := context.Background()
	for _, codec := range []string{"none", "zstd"} {
		t.Run(codec, func(t *testing.T) {
			data := bytes.Repeat([]byte("重复内容用于验证二次压缩\x00"), 12000)
			var warm, cold, out bytes.Buffer
			original, err := EncodeFrames(ctx, &warm, bytes.NewReader(data), codec, MinFrameBytes)
			if err != nil {
				t.Fatal(err)
			}
			value, err := RecompressCold(ctx, &cold, byteRanges(warm.Bytes()), original)
			if err != nil || !original.ColdMatches(value) || value.Level != ColdLevel || value.RawSHA256 != original.RawSHA256 {
				t.Fatal("二次压缩丢失逻辑字节或帧目录", err)
			}
			err = ReadRange(ctx, &out, byteRanges(cold.Bytes()), value, 0, value.RawBytes)
			if err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatal("冷层原始报文字节不一致", err)
			}
			tampered := value
			tampered.Frames = append([]Frame(nil), value.Frames...)
			tampered.Frames[0].RawSHA256 = Digest(nil)
			if original.ColdMatches(tampered) {
				t.Fatal("变化的原始帧身份被接受")
			}
			bad := bytes.Clone(warm.Bytes())
			bad[0] ^= 1
			if _, err = RecompressCold(ctx, io.Discard, byteRanges(bad), original); !errors.Is(err, ErrIntegrity) {
				t.Fatal("损坏的温层对象被转码", err)
			}
			wrongRaw, wrongStored := original, original
			wrongRaw.RawSHA256 = Digest(nil)
			wrongStored.StoredSHA256 = Digest(nil)
			for _, mismatch := range []Encoding{wrongRaw, wrongStored} {
				if _, err = RecompressCold(ctx, io.Discard, byteRanges(warm.Bytes()), mismatch); !errors.Is(err, ErrIntegrity) {
					t.Fatal("帧校验正确但整段证据不符的温层对象被转码", err)
				}
			}
			if _, err = RecompressCold(ctx, shortWriter{}, byteRanges(warm.Bytes()), original); !errors.Is(err, io.ErrShortWrite) {
				t.Fatal("二次压缩制品短写被忽略", err)
			}
		})
	}
	if _, err := RecompressCold(ctx, nil, nil, Encoding{}); !errors.Is(err, ErrIntegrity) {
		t.Fatal("无有效二次压缩输入未拒绝", err)
	}
}

func TestStagingAndTransferBudgetsForLargeArchives(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	release, err := ReserveStaging(root, 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	release()
	release()
	if _, err := ReserveStaging(root, -1); !errors.Is(err, ErrLimit) {
		t.Fatal("无效预算未拒绝", err)
	}
	if _, err := ReserveStaging(filepath.Join(root, "missing"), 1); err == nil {
		t.Fatal("缺失的暂存路径被保留")
	}
	if err := VerifyObjectVersion(ctx, &LocalObjects{Dir: root}, "invalid", "bad", Encoding{StoredBytes: 12}); !errors.Is(err, ErrIntegrity) {
		t.Fatal("无效对象未拒绝", err)
	}
	if TransferTimeout(Encoding{RawBytes: 64 << 20}) != TransferStartTimeout ||
		TransferTimeout(Encoding{RawBytes: 1 << 30}) <= TransferStartTimeout ||
		TransferTimeout(Encoding{StoredBytes: 2 * MaxStoredBytes}) > MaxTransferTimeout {
		t.Fatal("大小段的传输时限不符合预算")
	}
	call, cancel := context.WithTimeout(ctx, time.Nanosecond)
	defer cancel()
	_, err = RecompressCold(call, io.Discard, byteRanges(nil), Encoding{})
	if err == nil {
		t.Fatal("无效编码得到了冷层制品")
	}
}
