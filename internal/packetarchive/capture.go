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

// maxSealing 是同时封存的段数上限。磁盘短时变慢时抓包不停，持续跟不上才等待。
const maxSealing = 3

// segmentWriter 把刷盘、封存和建立下一段放到后台。这些操作要几十毫秒到数秒，放在抓包循环里会使内核缓冲溢出，
// 1 Gbit/s 时默认缓冲只够 2 秒。同一时间最多一次刷盘和一段预先建立，封存按先后顺序排列。
type segmentWriter struct {
	spool   *Spool
	pending *PendingCapture
	syncing chan error
	sealing []chan sealResult
	spare   chan spareSegment
}

type sealResult struct {
	capture Capture
	skipped uint64
	drops   *uint64
	err     error
}

type spareSegment struct {
	pending *PendingCapture
	err     error
}

// sync 把已写入的内容刷到磁盘。前一次还没有完成时跳过，返回 false。
func (w *segmentWriter) sync() (bool, error) {
	if w.syncing != nil {
		select {
		case err := <-w.syncing:
			if w.syncing = nil; err != nil {
				return false, err
			}
		default:
			return false, nil
		}
	}
	if err := w.pending.Recorder.Flush(); err != nil {
		return false, err
	}
	out, file, done := w.pending.out, w.pending.File, make(chan error, 1)
	w.syncing = done
	go func() {
		err := out.drain()
		if err == nil {
			err = file.Sync()
		}
		done <- err
	}()
	return true, nil
}

// settle 等待进行中的刷盘结束，之后才能关闭文件。
func (w *segmentWriter) settle() error {
	if w.syncing == nil {
		return nil
	}
	err := <-w.syncing
	w.syncing = nil
	return err
}

// prepare 在当前分段写过一半时提前建立下一段。
func (w *segmentWriter) prepare(header Capture) {
	if w.spare != nil || w.pending.Recorder.bytes.size < w.spool.SegmentBytes/2 {
		return
	}
	w.spare = make(chan spareSegment, 1)
	go func(result chan<- spareSegment) {
		pending, err := w.spool.Begin(header)
		result <- spareSegment{pending, err}
	}(w.spare)
}

// next 换到下一段。没有提前建好时当场建立。
func (w *segmentWriter) next(header Capture) error {
	if w.spare != nil {
		spare := <-w.spare
		if w.spare = nil; spare.err == nil {
			w.pending = spare.pending
			w.pending.Recorder.Capture.StartedAt = header.StartedAt
			return nil
		}
	}
	pending, err := w.spool.Begin(header)
	if err == nil {
		w.pending = pending
	}
	return err
}

// release 归还没有用上的分段。
func (w *segmentWriter) release() error {
	if w.spare == nil {
		return nil
	}
	spare := <-w.spare
	if w.spare = nil; spare.err != nil {
		return nil
	}
	return spare.pending.Discard()
}

// CapturePackets 独立保存接收字节，不依赖 Suricata 告警、流重组深度或 bypass 状态。
// 容量不足只停止该证据捕获循环；调用者负责呈现缺失范围，不能把缺失当作无流量。
func CapturePackets(ctx context.Context, s *Spool, header Capture, rotate time.Duration, source PacketSource, now func() time.Time, report func(CaptureProgress)) (err error) {
	if source == nil || s == nil || rotate < time.Second || rotate > time.Hour || now == nil {
		return ErrIntegrity
	}
	defer source.Close()
	header.ID = ""
	header.StartedAt = now().UTC()
	w := &segmentWriter{spool: s}
	if w.pending, err = s.Begin(header); err != nil {
		return err
	}
	baseline, baseErr := source.Drops()
	syncAt := header.StartedAt.Add(time.Second)
	// 已经封存的分段。封存完成之前，其中的报文不计入已持久保存的数量。
	var sealedPackets, sealedTruncated uint64
	var countersAt time.Time
	var durablePackets, durableTruncated uint64
	var socketDrops *uint64
	// 按规则不写盘的报文已经处理完，计入已处理数，不算采集缺口。
	var skipped uint64
	skip := s.skipPolicy()
	progress := func(id, state, code string, packets uint64) {
		if report != nil {
			report(CaptureProgress{ID: id, Interface: header.Interface, State: state, Code: code, Packets: decimal(packets), ObservedAt: now().UTC(),
				RunID: header.RunID, SettingsSHA256: header.SettingsSHA256, CountersAt: countersAt,
				DurablePackets: durablePackets, DurableTruncated: durableTruncated, SocketDrops: socketDrops})
		}
	}
	current := func(state, code string) {
		progress(w.pending.ID, state, code, w.pending.Recorder.Capture.Packets)
	}
	current("capturing", "")
	// written 是最近一次刷盘时写入的数量，刷盘完成后才成为已持久保存的数量。
	type counters struct {
		at                 time.Time
		packets, truncated uint64
		drops              *uint64
	}
	var written *counters
	confirm := func(v *counters) {
		if v != nil {
			countersAt, durablePackets, durableTruncated, socketDrops = v.at, v.packets, v.truncated, v.drops
		}
	}
	sealed := func(result sealResult) error {
		if result.err != nil {
			return result.err
		}
		sealedPackets += result.capture.Packets + result.skipped
		sealedTruncated += result.capture.TruncatedPackets
		confirm(&counters{now().UTC(), sealedPackets, sealedTruncated, result.drops})
		progress(result.capture.ID, "sealed", "", result.capture.Packets)
		return nil
	}
	drops := func() (*uint64, *uint64) {
		current, e := source.Drops()
		if e != nil {
			current = nil
		}
		var lost *uint64
		if baseErr == nil && e == nil && baseline != nil && current != nil && *current >= *baseline {
			value := *current - *baseline
			lost = &value
		}
		// 当前读取失败不能被封存的成功状态覆盖为已观测计数。
		if baseline, baseErr = current, e; current == nil {
			baseErr = ErrIntegrity
		}
		return current, lost
	}
	finish := func(termination string) func() sealResult {
		observed, lost := drops()
		end := now().UTC()
		if started := w.pending.Recorder.Capture.StartedAt; end.Before(started) {
			end = started
		}
		pending, count, syncing := w.pending, skipped, w.syncing
		w.syncing, written, skipped = nil, nil, 0
		return func() sealResult {
			if syncing != nil {
				if e := <-syncing; e != nil {
					_ = pending.Abort("capture_write_unconfirmed")
					return sealResult{err: e}
				}
			}
			e := pending.Seal(end, termination, lost)
			capture := pending.Recorder.Capture
			capture.ID = pending.ID
			return sealResult{capture, count, observed, e}
		}
	}
	abort := func(code string) {
		_ = w.settle()
		_ = w.pending.Abort(code)
		current("quarantined", code)
	}
	// collect 按先后顺序收取封存结果，最多留下 keep 段继续在后台封存。
	collect := func(keep int) error {
		for len(w.sealing) > 0 {
			var result sealResult
			if len(w.sealing) > keep {
				result = <-w.sealing[0]
			} else {
				select {
				case result = <-w.sealing[0]:
				default:
					return nil
				}
			}
			w.sealing = w.sealing[1:]
			if e := sealed(result); e != nil {
				return e
			}
		}
		return nil
	}
	defer func() {
		// 前一段封存失败时，后面的各段仍要等到有结果才能返回。
		for len(w.sealing) > 0 {
			if e := collect(0); err == nil {
				err = e
			}
		}
		if e := w.release(); err == nil {
			err = e
		}
	}()
	turn := func() error {
		// 多段仍在封存说明磁盘持续跟不上，等待最早的一段，不再继续堆积。
		if e := collect(maxSealing - 1); e != nil {
			_ = w.settle()
			_ = w.pending.Abort("capture_seal_unconfirmed")
			return e
		}
		seal := finish("rotation")
		done := make(chan sealResult, 1)
		w.sealing = append(w.sealing, done)
		go func() { done <- seal() }()
		header.StartedAt = now().UTC()
		if e := w.next(header); e != nil {
			return e
		}
		syncAt = header.StartedAt.Add(time.Second)
		current("capturing", "")
		return nil
	}
	for {
		if ctx.Err() != nil {
			termination := "shutdown"
			if errors.Is(context.Cause(ctx), ErrConfiguration) {
				termination = "configuration"
			}
			if e := collect(0); e != nil {
				_ = w.settle()
				_ = w.pending.Abort("capture_seal_unconfirmed")
				return e
			}
			return sealed(finish(termination)())
		}
		data, ci, vlan, readErr := source.Read()
		if readErr != nil && !errors.Is(readErr, ErrPollTimeout) {
			abort("capture_source_interrupted")
			return readErr
		}
		observed := now()
		if observed.Sub(w.pending.Recorder.Capture.StartedAt) >= rotate || len(data) > 0 && w.pending.Recorder.Capture.Packets >= MaxCapturePackets {
			if err = turn(); err != nil {
				return err
			}
		}
		if !observed.Before(syncAt) {
			if err = collect(maxSealing); err != nil {
				abort("capture_seal_unconfirmed")
				return err
			}
			started, e := w.sync()
			if e != nil {
				abort("capture_write_unconfirmed")
				return e
			}
			if started {
				confirm(written)
				written = nil
			}
			// 前面的分段还在封存时，当前分段的数量不能代表全部已写入的报文，等封存完成后再更新。
			if started && len(w.sealing) == 0 {
				counter, counterErr := source.Drops()
				if counterErr != nil {
					counter = nil
				}
				capture := &w.pending.Recorder.Capture
				written = &counters{observed.UTC(), sealedPackets + capture.Packets + skipped, sealedTruncated + capture.TruncatedPackets, counter}
			}
			syncAt = observed.Add(time.Second)
			current("capturing", "")
			w.prepare(header)
			skip = s.skipPolicy()
		}
		if readErr != nil {
			continue
		}
		if ci.CaptureLength != len(data) || len(data) < 1 {
			_ = w.settle()
			_ = w.pending.Abort("capture_record_invalid")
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
		err = w.pending.Recorder.Write(ci, data, vlan)
		if errors.Is(err, ErrRotate) {
			if err = turn(); err != nil {
				return err
			}
			err = w.pending.Recorder.Write(ci, data, vlan)
		}
		if err != nil {
			abort("capture_write_unconfirmed")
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
