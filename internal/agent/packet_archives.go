package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/control"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type PacketArchiveState struct {
	Enabled         bool                            `json:"enabled"`
	State           string                          `json:"state"`
	Code            string                          `json:"code,omitempty"`
	Codec           string                          `json:"codec"`
	ReservedBytes   string                          `json:"reserved_bytes"`
	QuotaBytes      string                          `json:"quota_bytes"`
	Interfaces      []packetarchive.CaptureProgress `json:"interfaces"`
	LastConfirmedID string                          `json:"last_confirmed_id,omitempty"`
	LastConfirmedAt *time.Time                      `json:"last_confirmed_at,omitempty"`
	LastSeal        *packetarchive.RetentionSummary `json:"last_seal,omitempty"`
	ObservedAt      time.Time                       `json:"observed_at"`
}
type PacketArchiveController struct {
	Config   config.Config
	Spool    *packetarchive.Spool
	Capture  *CaptureSupervisor
	WAL      *WAL
	mu       sync.Mutex
	state    PacketArchiveState
	progress map[string]packetarchive.CaptureProgress
	cancel   context.CancelFunc
	done     chan struct{}
	// transferIdle 是发送没有任何进展时的放弃时限，verifyWait 是全部发出后等待平台确认的时限。
	transferIdle, verifyWait time.Duration
}

func NewPacketArchiveController(c config.Config, w *WAL, capture *CaptureSupervisor) (*PacketArchiveController, error) {
	if !c.PacketCapture || capture == nil {
		return nil, packetarchive.ErrIntegrity
	}
	spool, err := packetarchive.NewSpool(w.DB, c.PacketDir, w.TenantID, w.SensorID, w.RegistrationID, c.PacketSpoolBytes, c.PacketSegmentBytes)
	if err != nil {
		return nil, err
	}
	if c.PacketRetentionFile != "" {
		if err := packetarchive.EnsureRetentionFile(c.PacketRetentionFile); err != nil {
			return nil, fmt.Errorf("建立留存策略：%w", err)
		}
	}
	spool.RetentionFile = c.PacketRetentionFile
	spool.Workers = hostBudget().Prepares
	return &PacketArchiveController{Config: c, Spool: spool, Capture: capture, WAL: w, transferIdle: packetarchive.TransferIdleTimeout, verifyWait: packetarchive.VerifyTimeout + time.Minute, progress: map[string]packetarchive.CaptureProgress{}, state: PacketArchiveState{Enabled: true, State: "waiting", Codec: c.PacketCodec, QuotaBytes: strconv.FormatInt(c.PacketSpoolBytes, 10), Interfaces: []packetarchive.CaptureProgress{}}}, nil
}
func (p *PacketArchiveController) Snapshot() PacketArchiveState {
	p.mu.Lock()
	v := p.state
	if p.state.LastConfirmedAt != nil {
		at := *p.state.LastConfirmedAt
		v.LastConfirmedAt = &at
	}
	v.Interfaces = []packetarchive.CaptureProgress{}
	for _, row := range p.progress {
		v.Interfaces = append(v.Interfaces, row)
	}
	p.mu.Unlock()
	used, err := p.Spool.Reserved()
	if err == nil {
		v.ReservedBytes = strconv.FormatInt(used, 10)
	} else {
		v.Code = "packet_spool_unavailable"
	}
	v.ObservedAt = time.Now().UTC()
	return v
}
func (p *PacketArchiveController) setState(state, code string) {
	p.mu.Lock()
	p.state.State, p.state.Code = state, code
	p.mu.Unlock()
	p.WAL.setFailure("packet_capture_unavailable", code != "")
}
func (p *PacketArchiveController) Start(ctx context.Context) {
	run, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.done = make(chan struct{})
	go func() {
		defer close(p.done)
		var tasks sync.WaitGroup
		tasks.Go(func() { p.captureLoop(run) })
		tasks.Go(func() { p.prepareLoop(run) })
		tasks.Wait()
	}()
}
func (p *PacketArchiveController) Close() {
	if p.cancel != nil {
		p.cancel()
		<-p.done
	}
}
func (p *PacketArchiveController) captureLoop(ctx context.Context) {
	var current string
	var stop context.CancelCauseFunc
	var complete chan error
	defer func() {
		if stop != nil {
			stop(context.Canceled)
			<-complete
		}
		p.setState("stopped", "")
	}()
	for ctx.Err() == nil {
		state := p.Capture.Snapshot()
		settings := state.CaptureSettings
		digest := control.CaptureSettingsDigest(control.CaptureSettings(settings))
		if settings.Promiscuous == nil {
			if !pause(ctx, 200*time.Millisecond) {
				return
			}
			continue
		}
		if complete != nil {
			select {
			case err := <-complete:
				stop = nil
				complete = nil
				current = ""
				if !errors.Is(err, packetarchive.ErrQuota) {
					p.setState("failed", "packet_source_unavailable")
					if !pause(ctx, 5*time.Second) {
						return
					}
					break
				}
				// 上传完一段就有空间，尽快恢复，减少原包缺口。
				p.setState("failed", "packet_spool_full")
				for wait := true; wait; wait = !p.Spool.HasRoom() {
					if !pause(ctx, 500*time.Millisecond) {
						return
					}
				}
				// 等待期间采集配置可能已经修改，重新读取后再开始。
				continue
			default:
			}
		}
		if digest != current {
			if stop != nil {
				stop(packetarchive.ErrConfiguration)
				<-complete
				stop = nil
				complete = nil
			}
			p.mu.Lock()
			p.progress = map[string]packetarchive.CaptureProgress{}
			p.mu.Unlock()
			if len(settings.Interfaces) == 0 {
				p.setState("stopped", "")
				current = digest
			} else {
				run, cancel := context.WithCancelCause(ctx)
				stop = cancel
				complete = make(chan error, 1)
				current = digest
				result := complete
				go func() { result <- p.captureInterfaces(run, settings, digest) }()
			}
		}
		if !pause(ctx, 200*time.Millisecond) {
			return
		}
	}
}
func (p *PacketArchiveController) captureInterfaces(ctx context.Context, settings CaptureSettings, digest string) error {
	call, cancel := context.WithTimeout(ctx, 15*time.Second)
	instructions, err := compileCaptureFilter(call, p.Config, settings.BPFFilter, packetarchive.SnapLength)
	cancel()
	if err != nil {
		return err
	}
	group, run := errgroup.WithContext(ctx)
	runID := store.RandomID("packet_run_")
	for _, name := range settings.Interfaces {
		group.Go(func() error {
			if _, err := net.InterfaceByName(name); err != nil {
				return err
			}
			source, mac, err := packetarchive.OpenSource(name, *settings.Promiscuous, instructions, hostBudget().ArchiveMiB)
			if err != nil {
				return err
			}
			p.setState("capturing", "")
			header := packetarchive.Capture{TenantID: p.WAL.TenantID, SensorID: p.WAL.SensorID, RegistrationID: p.WAL.RegistrationID, RunID: runID, Interface: name, InterfaceMAC: mac, SettingsSHA256: digest, BPFFilter: settings.BPFFilter, Promiscuous: *settings.Promiscuous}
			return packetarchive.CapturePackets(run, p.Spool, header, p.Config.PacketRotateInterval, source, time.Now, func(v packetarchive.CaptureProgress) { p.mu.Lock(); p.progress[name] = v; p.mu.Unlock() })
		})
	}
	return group.Wait()
}

// detectionBehind 表示未读的检测日志超过额度的四分之一。继续增长到额度时采集会停止，检测随之中断；原包暂存写满只影响原包。
func (p *PacketArchiveController) detectionBehind() bool {
	if p.Capture == nil {
		return false
	}
	unread, _ := strconv.ParseInt(p.Capture.Snapshot().SpoolBytes, 10, 64)
	return unread > max(p.Config.CaptureSpoolBytes/4, 128<<20)
}

// prepareLoop 压缩已封存的分段。它不占用上传通道，也不依赖平台连接，平台中断期间暂存中只保留压缩后的制品。
func (p *PacketArchiveController) prepareLoop(ctx context.Context) {
	p.each(ctx, p.Spool.Workers, func(limit int, busy map[string]bool) ([]packetarchive.LocalRecord, error) {
		// 检测日志积压时不开始新的压缩，把磁盘和处理器让给检测。
		if p.detectionBehind() {
			return nil, nil
		}
		return p.Spool.Sealed(limit, busy)
	}, func(row packetarchive.LocalRecord, failures int) time.Duration {
		done, err := p.Spool.Prepare(ctx, row.ID, p.Config.PacketCodec)
		if errors.Is(err, packetarchive.ErrQuota) {
			// 暂存放不下更多临时文件时先处理完前面的分段，不算故障。采集停止时另有提示。
			return 500 * time.Millisecond
		}
		if err != nil {
			// 小规格主机只有一个压缩任务。某段处理不了时让出位置，不能挡住后面的各段。
			if ctx.Err() != nil || p.abandon(row.ID, err) {
				return 0
			}
			return min(time.Second<<min(failures, 10), transport.RetryLimit)
		}
		if last := done.Capture.Retention; last != nil && (last.OriginalPackets > 0 || last.Degradation != "") {
			p.mu.Lock()
			p.state.LastSeal = last
			p.mu.Unlock()
		}
		return 0
	})
}

// Upload 并行上传最早的几段原包。每段都要等平台核验和保存，逐段上传跟不上高带宽留存。
func (p *PacketArchiveController) Upload(ctx context.Context, client sensorv1.SensorServiceClient) error {
	limit := hostBudget().Uploads
	slots := newUploadSlots(limit)
	p.each(ctx, limit, p.Spool.Pending, func(row packetarchive.LocalRecord, _ int) time.Duration {
		p.uploadUntilConfirmed(ctx, client, row, slots)
		return 0
	})
	return nil
}

// each 同时处理最早的若干段，同一段不会重复开始。handle 返回需要重试的间隔，等待期间先处理后面的各段，返回 0 表示处理完。
func (p *PacketArchiveController) each(ctx context.Context, limit int, next func(int, map[string]bool) ([]packetarchive.LocalRecord, error), handle func(row packetarchive.LocalRecord, failures int) time.Duration) {
	type outcome struct {
		id    string
		retry time.Duration
	}
	// busy 包含正在处理和等待重试的分段。
	busy, failures, due := map[string]bool{}, map[string]int{}, map[string]time.Time{}
	active := 0
	finished := make(chan outcome)
	var running sync.WaitGroup
	defer running.Wait()
	for ctx.Err() == nil {
		for id, at := range due {
			if !time.Now().Before(at) {
				delete(due, id)
				delete(busy, id)
			}
		}
		var rows []packetarchive.LocalRecord
		if active < limit {
			var err error
			if rows, err = next(limit-active, busy); err != nil {
				p.WAL.setFailure("packet_upload_unavailable", true)
			}
		}
		for _, row := range rows {
			busy[row.ID] = true
			active++
			count := failures[row.ID]
			running.Go(func() {
				retry := handle(row, count)
				select {
				case finished <- outcome{row.ID, retry}:
				case <-ctx.Done():
				}
			})
		}
		wait := time.NewTimer(200 * time.Millisecond)
		select {
		case result := <-finished:
			active--
			if result.retry > 0 {
				failures[result.id]++
				due[result.id] = time.Now().Add(result.retry)
			} else {
				delete(failures, result.id)
				delete(busy, result.id)
			}
		case <-wait.C:
		case <-ctx.Done():
		}
		wait.Stop()
	}
}

// abandon 记录一次失败。内容无法通过核对的分段改为隔离并返回 true，不再重试。
func (p *PacketArchiveController) abandon(id string, err error) bool {
	slog.Warn("原包归档待重试", "archive_id", id, "error", err)
	p.WAL.setFailure("packet_upload_unavailable", true)
	return (errors.Is(err, packetarchive.ErrIntegrity) || status.Code(err) == codes.DataLoss) &&
		p.Spool.Quarantine(id, "packet_validation_failed") == nil
}

// uploadUntilConfirmed 失败多半由链路或平台造成，换一段同样会失败，因此占着通道退避，不去尝试后面的各段。
func (p *PacketArchiveController) uploadUntilConfirmed(ctx context.Context, client sensorv1.SensorServiceClient, row packetarchive.LocalRecord, slots *uploadSlots) {
	for backoff := time.Second; ; backoff = min(backoff*2, transport.RetryLimit) {
		if !slots.acquire(ctx) {
			return
		}
		err := p.uploadSegment(ctx, client, row)
		slots.release(!interrupted(err))
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			p.WAL.setFailure("packet_upload_unavailable", false)
			p.mu.Lock()
			at := time.Now().UTC()
			p.state.LastConfirmedID, p.state.LastConfirmedAt = row.ID, &at
			p.mu.Unlock()
			return
		}
		if p.abandon(row.ID, err) || !pause(ctx, backoff) {
			return
		}
	}
}

func (p *PacketArchiveController) uploadSegment(ctx context.Context, client sensorv1.SensorServiceClient, row packetarchive.LocalRecord) error {
	// 重试时状态可能已经前进，例如平台确认后本机尚未删除原件。
	row, err := p.Spool.Record(row.ID)
	if err != nil {
		return err
	}
	if row.State == "acknowledged" && row.Acknowledgement != nil {
		return p.Spool.Confirm(*row.Acknowledgement)
	}
	return p.uploadOne(ctx, client, row)
}

var errTransferStalled = errors.New("原包上传长时间没有进展")

// interrupted 判断失败是否由链路或平台处理不过来造成，此时应减少同时上传的段数。
func interrupted(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled, codes.ResourceExhausted:
		return true
	}
	return errors.Is(err, errTransferStalled)
}

// uploadSlots 按结果调整同时上传的段数：中断后减一，成功后加一，始终保留一路。
// 慢链路上多路平分带宽会让每一份都传得更久，减少并行能尽快完成最早的一份。
type uploadSlots struct {
	mu                  sync.Mutex
	limit, running, max int
	changed             chan struct{}
}

func newUploadSlots(limit int) *uploadSlots {
	return &uploadSlots{limit: limit, max: limit, changed: make(chan struct{})}
}

func (s *uploadSlots) acquire(ctx context.Context) bool {
	for {
		s.mu.Lock()
		if s.running < s.limit {
			s.running++
			s.mu.Unlock()
			return ctx.Err() == nil
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return false
		}
	}
}

func (s *uploadSlots) release(completed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running--
	if completed {
		s.limit = min(s.max, s.limit+1)
	} else {
		s.limit = max(1, s.limit-1)
	}
	close(s.changed)
	s.changed = make(chan struct{})
}

func (p *PacketArchiveController) uploadOne(ctx context.Context, client sensorv1.SensorServiceClient, row packetarchive.LocalRecord) (err error) {
	file, row, err := p.Spool.OpenStored(row.ID)
	if err != nil {
		return err
	}
	defer file.Close()
	manifest, _, err := row.Manifest.JSON()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	watchdog := time.AfterFunc(p.transferIdle, func() { cancel(errTransferStalled) })
	defer watchdog.Stop()
	defer func() {
		if errors.Is(context.Cause(ctx), errTransferStalled) {
			err = errTransferStalled
		}
	}()
	stream, err := client.UploadPacketArchive(ctx)
	if err != nil {
		return err
	}
	defer stream.CloseSend()
	if err = stream.Send(&sensorv1.PacketArchiveChunk{ManifestJson: manifest}); err != nil {
		return err
	}
	buffer := make([]byte, 128*1024)
	var offset uint64
	for {
		n, e := file.Read(buffer)
		if n > 0 {
			if err = stream.Send(&sensorv1.PacketArchiveChunk{Offset: offset, Data: buffer[:n]}); err != nil {
				// 平台提前结束时发送只返回 EOF，真实原因须从接收侧取得。
				if _, final := stream.CloseAndRecv(); final != nil {
					return final
				}
				return err
			}
			offset += uint64(n)
			watchdog.Reset(p.transferIdle)
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
	}
	// 平台收齐后还要解码、核验并写入对象存储，这段时间没有字节往来。
	watchdog.Reset(p.verifyWait)
	ack, err := stream.CloseAndRecv()
	if err != nil {
		return err
	}
	if ack == nil || ack.Id != row.ID || ack.ExpiresAt == nil || ack.ExpiresAt.CheckValid() != nil || ack.StoredBytes > uint64(packetarchive.MaxStoredBytes) {
		return packetarchive.ErrIntegrity
	}
	return p.Spool.Confirm(packetarchive.Acknowledgement{ID: ack.Id, ManifestSHA256: ack.ManifestSha256, RawSHA256: ack.RawSha256, StoredSHA256: ack.StoredSha256, StoredBytes: int64(ack.StoredBytes), ObjectVersion: ack.ObjectVersion, ExpiresAt: ack.ExpiresAt.AsTime()})
}
func (p *PacketArchiveController) JSON() json.RawMessage {
	v, _ := json.Marshal(p.Snapshot())
	return v
}
