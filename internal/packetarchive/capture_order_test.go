package packetarchive

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"
	"github.com/kkx600/StarBeacon/internal/testpcap"
)

func TestCaptureOrderRestoresPackedSegment(t *testing.T) {
	s, row, _ := indexedFixture(t)
	stored, _, err := s.OpenStored(row.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	raw, err := os.Create(filepath.Join(t.TempDir(), "raw.pcapng"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := ReadRange(t.Context(), raw, RangeFile(stored), row.Manifest.Encoding, 0, row.Manifest.Encoding.RawBytes); err != nil {
		t.Fatal(err)
	}
	var ordered bytes.Buffer
	if err := WriteCaptureOrder(t.Context(), raw, &ordered); err != nil || int64(ordered.Len()) != row.Manifest.Encoding.RawBytes {
		t.Fatal("还原捕获顺序后内容长度变化", ordered.Len(), err)
	}
	expected, _, err := testpcap.IndexedSegment()
	if err != nil {
		t.Fatal(err)
	}
	reader, err := pcapgo.NewNgReader(&ordered, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	for i, frame := range expected {
		data, info, options, err := reader.ReadPacketDataWithOptions()
		if err != nil || *options.PacketID != uint64(i+1) || !bytes.Equal(data, frame.Raw) || !info.Timestamp.Equal(frame.Info.Timestamp) {
			t.Fatal("数据包没有按捕获顺序还原", i, err)
		}
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if err := WriteCaptureOrder(stopped, raw, &ordered); !errors.Is(err, context.Canceled) {
		t.Fatal("取消后仍继续写入", err)
	}
	if _, err := raw.WriteAt([]byte{1, 0, 0, 0}, 4); err != nil {
		t.Fatal(err)
	}
	if err := WriteCaptureOrder(t.Context(), raw, &ordered); !errors.Is(err, ErrIntegrity) {
		t.Fatal("没有拒绝长度损坏的文件", err)
	}
}
