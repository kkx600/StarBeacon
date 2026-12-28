package worker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"sync"
	"time"

	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/store"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
)

func (n *Notifier) processRawArchive(ctx context.Context, lease store.RawArchiveLease) store.RawArchiveProgress {
	result := store.RawArchiveProgress{Next: lease.Next, Written: lease.Written, State: "retry", Code: "archive_stream_unavailable"}
	stream, err := n.Bus.JS.Stream(ctx, n.Bus.StreamName(bus.RawArchive))
	if err != nil {
		return result
	}
	state := stream.CachedInfo().State
	if state.FirstSeq > math.MaxInt64 || state.LastSeq >= math.MaxInt64 {
		return result
	}
	if result.Next < int64(state.FirstSeq) {
		result.Next = int64(state.FirstSeq)
		if result.GapPossible = lease.Written != 0 || state.FirstTime.After(lease.StartsAt); result.GapPossible {
			result.GapUntil = state.FirstTime
		}
	}
	subject := n.Bus.Subject(bus.RawArchiveSubject + lease.TenantID)
	for range 16 {
		item, err := stream.GetMsg(ctx, uint64(result.Next), jetstream.WithGetMsgSubject(subject))
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			result.Next = max(result.Next, int64(state.LastSeq)+1)
			result.State, result.Code = "idle", ""
			return result
		}
		if err != nil {
			return result
		}
		if item.Subject != subject || item.Sequence >= math.MaxInt64 || item.Sequence < uint64(result.Next) {
			result.State, result.Code = "failed", "invalid_raw_record"
			return result
		}
		var envelope bus.Envelope
		if json.Unmarshal(item.Data, &envelope) != nil || envelope.TenantID != lease.TenantID || envelope.ReceivedAt.IsZero() {
			result.State, result.Code = "failed", "invalid_raw_record"
			return result
		}
		if envelope.ReceivedAt.Before(result.GapUntil) {
			result.GapUntil = envelope.ReceivedAt
		}
		result.Next = int64(item.Sequence)
		if envelope.ReceivedAt.Before(lease.StartsAt) {
			result.Next++
			continue
		}
		var batch sensorv1.EventBatch
		if proto.Unmarshal(envelope.Batch, &batch) != nil {
			result.State, result.Code = "failed", "invalid_raw_record"
			return result
		}
		active, err := n.DB.RawArchiveActive(ctx, lease)
		if err != nil || !active {
			return result
		}
		records, err := notify.RawRecords(lease.TenantID, &batch, envelope.ReceivedAt)
		if err != nil {
			result.State, result.Code = "failed", "invalid_raw_record"
			return result
		}
		outcome := n.Sender.SendRawArchive(ctx, lease.Config, lease.TenantID, records, false)
		result.State, result.Code = outcome.State, outcome.Code
		if outcome.State == "transport_written" {
			result.ReceivedAt, result.Frames = envelope.ReceivedAt, int64(outcome.FramesWritten)
			for _, record := range records {
				// 周期声明不写入检索库，不计入对账数量。
				if record.Format != contract.AlertPeriodSchema {
					result.Events++
				}
			}
			result.Written = int64(item.Sequence)
			result.Next++
		}
		return result
	}
	result.State, result.Code = "idle", ""
	return result
}

func (n *Notifier) archiveRaw(ctx context.Context) error {
	cursor := ""
	slots := make(chan struct{}, 4)
	var running sync.WaitGroup
	defer running.Wait()
	for ctx.Err() == nil {
		call, stop := context.WithTimeout(ctx, 5*time.Second)
		tenants, err := n.DB.NotificationTenants(call, cursor)
		stop()
		complete := true
		if err == nil {
			for _, tenant := range tenants {
				select {
				case slots <- struct{}{}:
				default:
					complete = false
				}
				if !complete {
					break
				}
				cursor = tenant
				call, stop := context.WithTimeout(ctx, 4*time.Second)
				lease, err := n.DB.LeaseRawArchive(call, tenant, n.Vault)
				stop()
				if err != nil || lease.Channel == "" {
					<-slots
					continue
				}
				running.Go(func() {
					defer func() { <-slots }()
					work, stop := context.WithTimeout(ctx, 20*time.Second)
					result := n.processRawArchive(work, lease)
					stop()
					finish, done := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
					defer done()
					if err := n.DB.FinishRawArchive(finish, lease, result); err != nil && !errors.Is(err, store.ErrConflict) {
						slog.Warn("原始日志归档水位未提交")
					} else if err == nil && result.State == "idle" {
						n.checkpointRaw(ctx, lease)
					}
				})
			}
			if complete && len(tenants) < 100 {
				cursor = ""
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(300 * time.Millisecond):
		}
	}
	return nil
}

// checkpointRaw 在没有积压时告知接收端已结束的小时应收到的数量。失败时保留，下次空闲再发。
func (n *Notifier) checkpointRaw(ctx context.Context, lease store.RawArchiveLease) {
	work, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	hours, err := n.DB.RawCheckpoints(work, lease.TenantID, lease.Channel)
	if err != nil || len(hours) == 0 {
		return
	}
	items, done := make([]notify.RawCheckpoint, len(hours)), make([]time.Time, len(hours))
	for i, hour := range hours {
		items[i] = notify.RawCheckpoint{TenantID: lease.TenantID, Start: hour.Hour.UTC(), End: hour.Hour.UTC().Add(time.Hour), Events: hour.Events, Frames: hour.Frames}
		done[i] = hour.Hour
	}
	if n.Sender.SendRawCheckpoints(work, lease.Config, items).State != "transport_written" {
		return
	}
	if err := n.DB.FinishRawCheckpoints(work, lease.TenantID, lease.Channel, done); err != nil {
		slog.Warn("原文转发的核对数量没有登记，下次会重复发送", "error", err)
	}
}

const (
	resendPage = 500
	resendTurn = 20 * time.Second
)

// resendRaw 从检索库读取原文补发。与实时转发分开执行，补发较多时不影响新数据。
func (n *Notifier) resendRaw(ctx context.Context) error {
	for ctx.Err() == nil {
		busy := false
		for cursor := ""; ctx.Err() == nil; {
			call, stop := context.WithTimeout(ctx, 5*time.Second)
			tenants, err := n.DB.NotificationTenants(call, cursor)
			stop()
			if err != nil || len(tenants) == 0 {
				break
			}
			for _, tenant := range tenants {
				cursor = tenant
				call, stop := context.WithTimeout(ctx, 4*time.Second)
				lease, err := n.DB.LeaseRawResend(call, tenant, n.Vault)
				stop()
				if err != nil || lease.ID == "" {
					continue
				}
				busy = true
				result := n.processResend(ctx, lease)
				finish, done := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
				if err := n.DB.AdvanceRawResend(finish, lease, result); err != nil && !errors.Is(err, store.ErrConflict) {
					slog.Warn("原文补发进度未提交，稍后从上次位置继续", "error", err)
				}
				done()
			}
		}
		wait := 3 * time.Second
		if busy {
			wait = 100 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
	return nil
}

func (n *Notifier) processResend(ctx context.Context, lease store.RawResendLease) store.RawResendProgress {
	result := store.RawResendProgress{Position: lease.Position, Hours: map[time.Time]int64{}}
	for started := time.Now(); time.Since(started) < resendTurn && ctx.Err() == nil; {
		work, stop := context.WithTimeout(ctx, 30*time.Second)
		records, next, err := n.ES.RawEvents(work, lease.TenantID, lease.Start, lease.End, result.Position, resendPage)
		if err != nil {
			stop()
			result.Code = "search_unavailable"
			return result
		}
		if len(records) == 0 {
			stop()
			result.Done = true
			return result
		}
		outcome := n.Sender.SendRawArchive(work, lease.Config, lease.TenantID, records, true)
		stop()
		if outcome.State != "transport_written" {
			// 从本页开头重新发送，接收端按事件编号去重。
			result.Code = outcome.Code
			return result
		}
		result.Position, result.Frames = next, result.Frames+int64(outcome.FramesWritten)
		for _, record := range records {
			result.Hours[record.ReceivedAt.UTC().Truncate(time.Hour)]++
		}
	}
	return result
}
