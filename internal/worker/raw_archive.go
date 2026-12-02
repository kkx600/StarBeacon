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
		result.GapPossible = lease.Written != 0 || state.FirstTime.After(lease.StartsAt)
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
		outcome := n.Sender.SendRawArchive(ctx, lease.Config, lease.TenantID, &batch)
		result.State, result.Code = outcome.State, outcome.Code
		if outcome.State == "transport_written" {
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
