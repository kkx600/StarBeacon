package packetarchive

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/gopacket/gopacket"
)

var ErrPollTimeout = errors.New("原包捕获轮询超时")

// PacketSource 的原字节只在下一次 Read 之前有效，捕获循环必须同步写入后再读下一帧。
type PacketSource interface {
	Read() ([]byte, gopacket.CaptureInfo, *uint16, error)
	Drops() (*uint64, error)
	Close()
}

type CaptureProgress struct {
	ID                               string    `json:"id"`
	Interface                        string    `json:"interface"`
	State                            string    `json:"state"`
	Code                             string    `json:"code,omitempty"`
	Packets                          string    `json:"packets"`
	ObservedAt                       time.Time `json:"observed_at"`
	RunID, SettingsSHA256            string    `json:"-"`
	CountersAt                       time.Time `json:"-"`
	DurablePackets, DurableTruncated uint64    `json:"-"`
	SocketDrops                      *uint64   `json:"-"`
}

// 抓包环容量，按每接口计，1 Gbit/s 下每 128 MiB 约缓冲 1 秒。
// 原包记录每秒刷盘并逐段封存，停顿较长；应用计量只在内存中累计。
const (
	ArchiveBufferMiB = 256
	MeterBufferMiB   = 64
)

// CapturePackets 独立保存接收字节，不依赖 Suricata 告警、流重组深度或 bypass 状态。
// 容量不足只停止该证据捕获循环；调用者负责呈现缺失范围，不能把缺失当作无流量。
func CapturePackets(ctx context.Context, s *Spool, header Capture, rotate time.Duration, source PacketSource, now func() time.Time, report func(CaptureProgress)) error {
	if source == nil || s == nil || rotate < time.Second || rotate > time.Hour || now == nil {
		return ErrIntegrity
	}
	defer source.Close()
	header.ID = ""
	header.StartedAt = now().UTC()
	pending, err := s.Begin(header)
	if err != nil {
		return err
	}
	baseline, baseErr := source.Drops()
	syncAt := header.StartedAt.Add(time.Second)
	var sealedPackets, sealedTruncated uint64
	var countersAt time.Time
	var durablePackets, durableTruncated uint64
	var socketDrops *uint64
	// 按规则不写盘的报文已经处理完，计入已处理数，不算采集缺口。
	var skipped uint64
	skip := s.skipPolicy()
	recordCounters := func(current *uint64) {
		countersAt, socketDrops = now().UTC(), current
		durablePackets = sealedPackets + pending.Recorder.Capture.Packets + skipped
		durableTruncated = sealedTruncated + pending.Recorder.Capture.TruncatedPackets
	}
	progress := func(state, code string) {
		if report != nil {
			report(CaptureProgress{ID: pending.ID, Interface: header.Interface, State: state, Code: code, Packets: decimal(pending.Recorder.Capture.Packets), ObservedAt: now().UTC(),
				RunID: header.RunID, SettingsSHA256: header.SettingsSHA256, CountersAt: countersAt,
				DurablePackets: durablePackets, DurableTruncated: durableTruncated, SocketDrops: socketDrops})
		}
	}
	progress("capturing", "")
	seal := func(termination string) error {
		current, e := source.Drops()
		counterErr := e
		if counterErr != nil {
			current = nil
		}
		var drops *uint64
		if baseErr == nil && e == nil && baseline != nil && current != nil && *current >= *baseline {
			value := *current - *baseline
			drops = &value
		}
		end := now().UTC()
		if end.Before(pending.Recorder.Capture.StartedAt) {
			end = pending.Recorder.Capture.StartedAt
		}
		if e = pending.Seal(end, termination, drops); e != nil {
			return e
		}
		recordCounters(current)
		sealedPackets, sealedTruncated, skipped = durablePackets, durableTruncated, 0
		progress("sealed", "")
		baseline, baseErr = current, counterErr
		// 当前读取失败不能被 Seal 的成功状态覆盖为已观测计数。
		if current == nil {
			baseErr = ErrIntegrity
		}
		return nil
	}
	for {
		if ctx.Err() != nil {
			termination := "shutdown"
			if errors.Is(context.Cause(ctx), ErrConfiguration) {
				termination = "configuration"
			}
			if err = seal(termination); err != nil {
				return err
			}
			return nil
		}
		data, ci, vlan, readErr := source.Read()
		if readErr != nil && !errors.Is(readErr, ErrPollTimeout) {
			_ = pending.Abort("capture_source_interrupted")
			progress("quarantined", "capture_source_interrupted")
			return readErr
		}
		observed := now()
		if observed.Sub(pending.Recorder.Capture.StartedAt) >= rotate || len(data) > 0 && pending.Recorder.Capture.Packets >= MaxCapturePackets {
			if err = seal("rotation"); err != nil {
				return err
			}
			header.StartedAt = now().UTC()
			pending, err = s.Begin(header)
			if err != nil {
				return err
			}
			syncAt = header.StartedAt.Add(time.Second)
			progress("capturing", "")
		}
		if !observed.Before(syncAt) {
			if err = pending.Recorder.Flush(); err == nil {
				err = pending.File.Sync()
			}
			if err != nil {
				_ = pending.Abort("capture_write_unconfirmed")
				progress("quarantined", "capture_write_unconfirmed")
				return err
			}
			syncAt = observed.Add(time.Second)
			current, counterErr := source.Drops()
			if counterErr != nil {
				current = nil
			}
			recordCounters(current)
			progress("capturing", "")
			skip = s.skipPolicy()
		}
		if readErr != nil {
			continue
		}
		if ci.CaptureLength != len(data) || len(data) < 1 {
			_ = pending.Abort("capture_record_invalid")
			return ErrIntegrity
		}
		if skip != nil {
			if frame := retentionFlow(data, vlan); frame.key.A.IsValid() && skip.Skips(frame.key.A, frame.key.B) {
				skipped++
				continue
			}
		}
		if ci.CaptureLength > SnapLength {
			data = data[:SnapLength]
			ci.CaptureLength = SnapLength
		}
		err = pending.Recorder.Write(ci, data, vlan)
		if errors.Is(err, ErrRotate) {
			if err = seal("rotation"); err != nil {
				return err
			}
			header.StartedAt = now().UTC()
			pending, err = s.Begin(header)
			if err != nil {
				return err
			}
			syncAt = header.StartedAt.Add(time.Second)
			err = pending.Recorder.Write(ci, data, vlan)
		}
		if err != nil {
			_ = pending.Abort("capture_write_unconfirmed")
			progress("quarantined", "capture_write_unconfirmed")
			return err
		}
	}
}

var ErrConfiguration = errors.New("原包捕获配置已变更")

// RangeFile 只读取已封存的同一个文件句柄，避免以路径重新打开造成对象版本漂移。
func RangeFile(file io.ReaderAt) RangeSource {
	return func(_ context.Context, offset, length int64) (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(file, offset, length)), nil
	}
}
