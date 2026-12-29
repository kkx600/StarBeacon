package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"runtime"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/kkx600/StarBeacon/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// 每路传输都要解码并核验整段原包，并发随处理器数量变化。暂存空间另由 ReserveStaging 约束。
var packetTransfers = make(chan struct{}, min(32, max(4, runtime.GOMAXPROCS(0))))

func (s *Server) UploadPacketArchive(stream grpc.ClientStreamingServer[sensorv1.PacketArchiveChunk, sensorv1.PacketArchiveAck]) error {
	if !s.ControlOnly || s.Packets == nil || s.PacketStaging == "" {
		return status.Error(codes.Unimplemented, "原包归档存储未配置")
	}
	select {
	case packetTransfers <- struct{}{}:
	default:
		return status.Error(codes.ResourceExhausted, "原包传输额度已满，请保留本地原包重试")
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	done := make(chan error, 1)
	budget := make(chan time.Duration)
	go func() {
		defer func() { <-packetTransfers }()
		done <- s.receivePacketArchive(ctx, stream, func(limit time.Duration) {
			select {
			case budget <- limit:
			case <-ctx.Done():
			}
		})
	}()
	timer := time.NewTimer(packetarchive.TransferStartTimeout)
	defer timer.Stop()
	for {
		select {
		case duration := <-budget:
			timer.Reset(duration)
		case err := <-done:
			return err
		case <-timer.C:
			return status.Error(codes.DeadlineExceeded, "原包传输超时，请保留本地原包")
		case <-ctx.Done():
			return status.FromContextError(ctx.Err()).Err()
		}
	}
}
func (s *Server) receivePacketArchive(ctx context.Context, stream grpc.ClientStreamingServer[sensorv1.PacketArchiveChunk, sensorv1.PacketArchiveAck], extend func(time.Duration)) error {
	id, err := s.identity(ctx)
	if err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	if first == nil || first.Offset != 0 || len(first.Data) != 0 || len(first.ManifestJson) > packetarchive.MaxManifestBytes || len(first.ManifestJson) == 0 {
		return status.Error(codes.InvalidArgument, "原包首个消息需为有界冻结目录")
	}
	manifest, err := packetarchive.ParseManifest(first.ManifestJson)
	if err != nil || manifest.Encoding.Level == packetarchive.ColdLevel {
		return status.Error(codes.InvalidArgument, "原包目录格式无效")
	}
	extend(packetarchive.TransferIdleTimeout)
	// 共享存储低于准入保留空间时先拒绝新数据并触发回收，避免在回收前写满磁盘。
	if measurer, ok := s.Packets.(packetarchive.Measurer); ok {
		usage, err := measurer.Usage()
		if err != nil {
			return status.Error(codes.Unavailable, "原包存储容量暂不可读，请保留本地原包")
		}
		if !s.PacketPool.Admit(usage, manifest.Encoding.StoredBytes) {
			if s.PacketPressure != nil {
				s.PacketPressure()
			}
			return status.Error(codes.ResourceExhausted, "平台原包存储空间不足，正在回收最早的原包，请保留本地原包稍后重试")
		}
	}
	row, acquired, err := s.DB.BeginPacketArchive(ctx, id, manifest)
	if err != nil {
		if errors.Is(err, store.ErrPacketBusy) {
			return status.Error(codes.ResourceExhausted, "原包已有传输在进行，请保留原包稍后重试")
		}
		return status.Error(codes.FailedPrecondition, "原包身份、目录或持久状态未能核对")
	}
	if acquired {
		renewing := s.renewPacketLease(ctx, id, row)
		defer func() {
			renewing()
			release, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.DB.ReleasePacketLease(release, id, row)
		}()
	}
	size := manifest.Encoding.StoredBytes
	release, err := packetarchive.ReserveStaging(s.PacketStaging, manifest.Encoding.RawBytes+2*size)
	if err != nil {
		return status.Error(codes.ResourceExhausted, "原包校验暂存空间不足，请保留本地原包重试")
	}
	defer release()
	file, err := os.CreateTemp(s.PacketStaging, ".packet-transfer-")
	if err != nil {
		return status.Error(codes.Unavailable, "原包验证暂存不可用")
	}
	defer file.Close()
	defer os.Remove(file.Name())
	hash := sha256.New()
	var offset, checked int64
	extended := time.Now()
	for {
		if ctx.Err() != nil {
			return status.Error(codes.DeadlineExceeded, "原包传输已取消")
		}
		chunk, e := stream.Recv()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if chunk == nil || len(chunk.ManifestJson) != 0 || len(chunk.Data) < 1 || len(chunk.Data) > 128*1024 || chunk.Offset != uint64(offset) || int64(len(chunk.Data)) > manifest.Encoding.StoredBytes-offset {
			return status.Error(codes.InvalidArgument, "原包块偏移、长度或目录不符合冻结约定")
		}
		if offset == 0 || offset-checked >= 4*1024*1024 {
			if _, e = s.identity(ctx); e != nil {
				return e
			}
			checked = offset
		}
		if time.Since(extended) >= time.Second {
			extend(packetarchive.TransferIdleTimeout)
			extended = time.Now()
		}
		n, e := file.Write(chunk.Data)
		if e != nil || n != len(chunk.Data) {
			return status.Error(codes.Unavailable, "原包验证暂存写入中断")
		}
		_, _ = hash.Write(chunk.Data)
		offset += int64(n)
	}
	if offset != manifest.Encoding.StoredBytes || hex.EncodeToString(hash.Sum(nil)) != manifest.Encoding.StoredSHA256 {
		return status.Error(codes.DataLoss, "原包存储字节与冻结摘要不一致")
	}
	extend(packetarchive.VerifyTimeout)
	// 暂存文件只供本次核验，结束即删除，持久化由对象存储写入保证，不单独刷盘。
	decoded, err := os.CreateTemp(s.PacketStaging, ".packet-validation-")
	if err != nil {
		return status.Error(codes.Unavailable, "原包格式验证暂存不可用")
	}
	defer decoded.Close()
	defer os.Remove(decoded.Name())
	if err = packetarchive.ReadRange(ctx, decoded, packetarchive.RangeFile(file), manifest.Encoding, 0, manifest.Encoding.RawBytes); err == nil {
		err = packetarchive.ValidateManifestRawFile(ctx, decoded, manifest)
	}
	if err != nil {
		return status.Error(codes.DataLoss, "原包解码或捕获目录不一致，本地原件不得回收")
	}
	if !acquired {
		object := row.ReadObject()
		if err = packetarchive.ReadRange(ctx, io.Discard, object.Source(s.Packets, s.ColdPackets), object.Encoding, 0, manifest.Encoding.RawBytes); err != nil {
			return status.Error(codes.Unavailable, "原包既有对象版本无法确认")
		}
	} else {
		var observed store.PacketArchiveObservations
		if manifest.Encoding.Schema == packetarchive.PackedSchema {
			observed.Index, err = packetarchive.BuildSegmentIndex(ctx, decoded, manifest)
			if err != nil {
				return status.Error(codes.DataLoss, "原包分段帧与会话目录不一致")
			}
		}
		observed.Flows, observed.Limited, err = packetarchive.ObserveSegmentFlows(ctx, decoded, manifest, observed.Index)
		if err != nil {
			return status.Error(codes.Unavailable, "原包会话分段尚未核验")
		}
		if _, err = file.Seek(0, io.SeekStart); err != nil {
			return status.Error(codes.Unavailable, "原包制品读取不可用")
		}
		version, e := s.Packets.Put(ctx, row.ObjectKey, packetarchive.VerifiedFile{File: file}, manifest.Encoding.StoredBytes, manifest.Encoding.StoredSHA256)
		if e != nil {
			return status.Error(codes.Unavailable, "原包对象版本未持久确认，请保留原件")
		}
		if err = s.DB.RegisterPacketObject(ctx, id, row, version); err != nil {
			return status.Error(codes.Unavailable, "原包对象版本目录未持久确认")
		}
		row, err = s.DB.CompletePacketArchive(ctx, id, row, observed)
		if err != nil {
			return status.Error(codes.Unavailable, "原包目录提交结果尚未确认")
		}
	}
	if _, err = s.identity(ctx); err != nil {
		return err
	}
	ack := row.Acknowledgement()
	return stream.SendAndClose(&sensorv1.PacketArchiveAck{Id: ack.ID, ManifestSha256: ack.ManifestSHA256, RawSha256: ack.RawSHA256, StoredSha256: ack.StoredSHA256, StoredBytes: uint64(ack.StoredBytes), ObjectVersion: ack.ObjectVersion, ExpiresAt: timestamppb.New(ack.ExpiresAt)})
}

// renewPacketLease 在传输和核验期间续租，返回的函数停止续租并等待在途更新结束，避免释放后又被延长。
func (s *Server) renewPacketLease(ctx context.Context, id transport.SensorIdentity, row store.PacketArchive) func() {
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(packetarchive.TransferLeaseRenewal)
		defer ticker.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-ticker.C:
			}
			call, cancel := context.WithTimeout(run, 10*time.Second)
			err := s.DB.RenewPacketLease(call, id, row)
			cancel()
			if err != nil && run.Err() == nil {
				slog.Warn("原包上传租约续期失败", "archive_id", row.ID, "error", err)
			}
		}
	}()
	return func() {
		stop()
		<-done
	}
}
