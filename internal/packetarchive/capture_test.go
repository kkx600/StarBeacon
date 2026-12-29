package packetarchive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
	bolt "go.etcd.io/bbolt"
)

type captureFixture struct {
	read   func() ([]byte, gopacket.CaptureInfo, *uint16, error)
	stats  func() (*uint64, error)
	closed bool
}

func (f *captureFixture) Read() ([]byte, gopacket.CaptureInfo, *uint16, error) { return f.read() }
func (f *captureFixture) Drops() (*uint64, error) {
	if f.stats != nil {
		return f.stats()
	}
	return nil, os.ErrNotExist
}
func (f *captureFixture) Close() { f.closed = true }

func TestCaptureRotationPreservesFrameAcrossBoundaries(t *testing.T) {
	s, _ := testSpool(t)
	h := captureHeader()
	clock := h.StartedAt
	ctx, cancel := context.WithCancelCause(context.Background())
	payload := bytes.Repeat([]byte{0x29}, 200000)
	calls := 0
	stats := uint64(3)
	source := &captureFixture{stats: func() (*uint64, error) { v := stats; return &v, nil }}
	source.read = func() ([]byte, gopacket.CaptureInfo, *uint16, error) {
		calls++
		if calls == 10 {
			cancel(ErrConfiguration)
			return nil, gopacket.CaptureInfo{}, nil, ErrPollTimeout
		}
		clock = clock.Add(100 * time.Millisecond)
		stats++
		return payload, gopacket.CaptureInfo{Timestamp: clock, CaptureLength: len(payload), Length: len(payload)}, nil, nil
	}
	if err := CapturePackets(ctx, s, h, 30*time.Second, source, func() time.Time { return clock }, nil); err != nil {
		t.Fatal(err)
	}
	if !source.closed {
		t.Fatal("捕获句柄未关闭")
	}
	rows, err := s.List()
	if err != nil || len(rows) != 2 {
		t.Fatal(len(rows), err)
	}
	packets := 0
	for _, row := range rows {
		if row.State != "sealed" || row.Capture.KernelDrops == nil {
			t.Fatal("实际计数被遗漏", row.State)
		}
		path, _ := s.path(row.ID, ".raw")
		f, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		reader, e := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if e != nil {
			t.Fatal(e)
		}
		for {
			raw, ci, e := reader.ReadPacketData()
			if e == io.EOF {
				break
			}
			if e != nil || !bytes.Equal(raw, payload) || ci.Length != len(payload) {
				t.Fatal("轮转边界原包丢失或被修改", e)
			}
			packets++
		}
		f.Close()
	}
	if packets != 9 || rows[0].Capture.Termination != "configuration" {
		t.Fatal("轮转遗漏当前读取帧或关闭原因不真实", packets)
	}
}

func TestCaptureTimeoutsRotationAndUnknownCounterRemainExplicit(t *testing.T) {
	s, _ := testSpool(t)
	h := captureHeader()
	clock := h.StartedAt
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	source := &captureFixture{read: func() ([]byte, gopacket.CaptureInfo, *uint16, error) {
		calls++
		clock = clock.Add(time.Second)
		if calls == 4 {
			cancel()
		}
		return nil, gopacket.CaptureInfo{}, nil, ErrPollTimeout
	}}
	if err := CapturePackets(ctx, s, h, 2*time.Second, source, func() time.Time { return clock }, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := s.List()
	if err != nil || len(rows) != 3 {
		t.Fatal(len(rows), err)
	}
	for _, row := range rows {
		if row.Capture.KernelDrops != nil || row.Capture.CounterState != "unavailable" || row.Capture.Packets != 0 {
			t.Fatal("未观测被填成零")
		}
	}
}

func TestCaptureSourceErrorAndInvalidFramesRetainPartialEvidence(t *testing.T) {
	for _, code := range []string{"source", "frame", "vlan", "oversize"} {
		t.Run(code, func(t *testing.T) {
			s, _ := testSpool(t)
			h := captureHeader()
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			source := &captureFixture{read: func() ([]byte, gopacket.CaptureInfo, *uint16, error) {
				calls++
				raw := []byte{1, 2, 3}
				ci := gopacket.CaptureInfo{Timestamp: h.StartedAt, CaptureLength: 3, Length: 3}
				if calls == 1 {
					return raw, ci, nil, nil
				}
				switch code {
				case "source":
					return nil, ci, nil, io.ErrUnexpectedEOF
				case "frame":
					ci.CaptureLength = 2
				case "vlan":
					v := uint16(5000)
					return raw, ci, &v, nil
				case "oversize":
					raw = make([]byte, SnapLength+1)
					ci.CaptureLength = len(raw)
					ci.Length = len(raw)
					cancel()
				}
				return raw, ci, nil, nil
			}}
			err := CapturePackets(ctx, s, h, 30*time.Second, source, func() time.Time { return h.StartedAt }, nil)
			rows, e := s.List()
			if e != nil || len(rows) != 1 || !source.closed {
				t.Fatal(e)
			}
			if code == "oversize" {
				if err != nil || rows[0].Capture.TruncatedPackets != 1 || rows[0].State != "sealed" {
					t.Fatal("大帧截断未标注", err)
				}
			} else if err == nil || rows[0].State != "quarantined" {
				t.Fatal("中断现场被当成完整证据", err)
			}
		})
	}
}

func TestCaptureRejectsInvalidBudgetAndMissingSource(t *testing.T) {
	s, _ := testSpool(t)
	h := captureHeader()
	if err := CapturePackets(context.Background(), s, h, time.Second, nil, time.Now, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	source := &captureFixture{}
	if err := CapturePackets(context.Background(), s, h, 0, source, time.Now, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
}

// 分段写过一半就在后台建好下一段。换段不丢报文，没有用上的分段不留下记录、文件和额度。
func TestCapturePreparesTheNextSegmentAndReturnsUnusedOnes(t *testing.T) {
	s, _ := testSpool(t)
	s.Quota = 64 << 20
	h := captureHeader()
	clock := h.StartedAt
	ctx, cancel := context.WithCancel(context.Background())
	payload := bytes.Repeat([]byte{0x31}, 100_000)
	calls := 0
	var durable, last uint64
	source := &captureFixture{stats: func() (*uint64, error) { v := uint64(0); return &v, nil }}
	source.read = func() ([]byte, gopacket.CaptureInfo, *uint16, error) {
		// 每段约 10 个报文，停在第五段写过一半之后。
		if calls++; calls == 48 {
			cancel()
			return nil, gopacket.CaptureInfo{}, nil, ErrPollTimeout
		}
		clock = clock.Add(1100 * time.Millisecond)
		time.Sleep(2 * time.Millisecond)
		return payload, gopacket.CaptureInfo{Timestamp: clock, CaptureLength: len(payload), Length: len(payload)}, nil, nil
	}
	states := map[string]int{}
	if err := CapturePackets(ctx, s, h, 10*time.Minute, source, func() time.Time { return clock }, func(v CaptureProgress) {
		states[v.State]++
		if durable = v.DurablePackets; durable < last {
			t.Error("已持久保存的数量倒退", last, durable)
		}
		last = durable
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	packets, reserved := uint64(0), int64(0)
	for _, row := range rows {
		if row.State != "sealed" || row.Capture.Packets == 0 || row.Capture.EndedAt.Before(row.Capture.StartedAt) {
			t.Error("封存的分段不完整", row.State, row.Capture.Packets)
		}
		packets += row.Capture.Packets
		reserved += row.ReservedBytes
	}
	if packets != 47 || durable != 47 || states["sealed"] != len(rows) || len(rows) < 4 {
		t.Error("报文、封存次数或持久数量不符", packets, durable, states, len(rows))
	}
	files, err := os.ReadDir(s.Dir)
	if err != nil || len(files) != len(rows) {
		t.Error("留下了没有用上的分段文件", len(files), len(rows), err)
	}
	var used int64
	if err = s.DB.View(func(tx *bolt.Tx) error { used, err = usageValue(tx); return err }); err != nil || used != reserved {
		t.Error("没有归还提前预留的额度", used, reserved, err)
	}
}

func TestPreparedSegmentReservesOnlyWhatItUses(t *testing.T) {
	s, _ := testSpool(t)
	pending, err := s.Begin(captureHeader())
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0x42}, 1000)
	for range 200 {
		if err = pending.Recorder.Write(gopacket.CaptureInfo{Timestamp: captureHeader().StartedAt, CaptureLength: len(payload), Length: len(payload)}, payload, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err = pending.Discard(); !errors.Is(err, ErrIntegrity) {
		t.Fatal("写有报文的分段不能丢弃", err)
	}
	if err = pending.Seal(captureHeader().StartedAt.Add(time.Second), "rotation", nil); err != nil {
		t.Fatal(err)
	}
	before, _ := s.Record(pending.ID)
	row, err := s.Prepare(t.Context(), pending.ID, "zstd")
	if err != nil {
		t.Fatal(err)
	}
	if want := row.Manifest.Encoding.StoredBytes + packetReservationOverhead; row.ReservedBytes != want || row.ReservedBytes >= before.ReservedBytes {
		t.Error("压缩后没有按实际大小占用额度", before.ReservedBytes, row.ReservedBytes, want)
	}
}
