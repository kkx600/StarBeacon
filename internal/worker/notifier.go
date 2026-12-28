package worker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/store"
	"golang.org/x/sync/errgroup"
)

const notificationConcurrency = 8

type Notifier struct {
	Bus    *bus.Bus
	DB     *store.Postgres
	Vault  *secrets.Vault
	Sender notify.Sender
	// ES 用于从检索库补发原文，没有配置时不执行补发。
	ES *store.Elasticsearch
}

func (n *Notifier) Enqueue(ctx context.Context, data []byte) error {
	var batch struct {
		TenantID string                  `json:"tenant_id"`
		BatchID  string                  `json:"batch_id"`
		Alerts   []notify.Summary        `json:"alerts"`
		Quality  []notify.QualitySummary `json:"quality"`
	}
	if len(data) > 4*1024*1024 || json.Unmarshal(data, &batch) != nil {
		return notify.ErrBatch
	}
	if len(batch.Quality) > 0 {
		if len(batch.Alerts) != 0 || notify.ValidateQuality(batch.TenantID, batch.BatchID, batch.Quality) != nil {
			return notify.ErrBatch
		}
		return n.DB.EnqueueQualityNotifications(ctx, batch.TenantID, batch.BatchID, batch.Quality, n.Vault)
	}
	if err := notify.ValidateBatch(batch.TenantID, batch.BatchID, batch.Alerts); err != nil {
		return err
	}
	if len(batch.Alerts) == 0 {
		return nil
	}
	return n.DB.EnqueueNotifications(ctx, batch.TenantID, batch.BatchID, batch.Alerts, n.Vault, "")
}

// enqueueOrQuarantine 对永久错误先隔离摘要再确认，坏批次不能无限占据处理位。
// 不保留未经验证的正文，避免把注入的凭据写入隔离日志。
func (n *Notifier) enqueueOrQuarantine(ctx context.Context, data []byte) error {
	err := n.Enqueue(ctx, data)
	if !errors.Is(err, notify.ErrBatch) {
		return err
	}
	digest := store.Hash(string(data))
	return n.Bus.Publish(ctx, "sb.quarantine", "notify_"+digest, map[string]any{"reason": "notification_batch_invalid", "sha256": digest, "bytes": len(data), "quarantined_at": time.Now().UTC()})
}

func (n *Notifier) consume(ctx context.Context) error {
	for ctx.Err() == nil {
		consumer, err := n.Bus.NotificationConsumer(ctx)
		if err == nil {
			err = consume(ctx, bus.Indexed, consumer, notificationConcurrency, n.enqueueOrQuarantine)
		}
		if ctx.Err() != nil {
			return nil
		}
		slog.Warn("通知队列暂时不可用", "error", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}

func (n *Notifier) deliver(ctx context.Context) error {
	cursor := ""
	slots := make(chan struct{}, 8)
	var pending sync.WaitGroup
	defer pending.Wait()
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 5*time.Second)
		tenants, err := n.DB.NotificationTenants(work, cursor)
		cancel()
		if err == nil {
			completedPage := true
			for _, tenant := range tenants {
				select {
				case slots <- struct{}{}:
				default:
					completedPage = false
				}
				if !completedPage {
					break
				}
				cursor = tenant
				work, cancel := context.WithTimeout(ctx, 5*time.Second)
				if err := n.DB.EnqueueAlertEscalations(work, tenant, n.Vault); err != nil {
					slog.Warn("告警升级通知待重试")
				}
				cancel()
				work, cancel = context.WithTimeout(ctx, 5*time.Second)
				if err := n.DB.EnqueueGatewayNotices(work, tenant, n.Vault); err != nil {
					slog.Warn("网关观察通知待重试")
				}
				cancel()
				work, cancel = context.WithTimeout(ctx, 5*time.Second)
				if err := n.DB.ExpireDecisionPlans(work, tenant, n.Vault); err != nil {
					slog.Warn("处置方案超时通知待重试")
				}
				cancel()
				work, cancel = context.WithTimeout(ctx, 5*time.Second)
				if err := n.DB.ExpireEmergencyRevocations(work, tenant); err != nil {
					slog.Warn("应急撤销超时审计待重试")
				}
				cancel()
				work, cancel = context.WithTimeout(ctx, 5*time.Second)
				if err := n.DB.EnqueueResponseNotices(work, tenant, n.Vault); err != nil {
					slog.Warn("处置通知待重试")
				}
				cancel()
				// 领取不随停止信号取消：提交后丢失租约的任务只能标为结果未知。停止后发送立即失败，任务退回重试。
				work, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				lease, leaseError := n.DB.LeaseNotification(work, tenant, n.Vault)
				cancel()
				if errors.Is(leaseError, pgx.ErrNoRows) || lease.ID == "" {
					<-slots
					continue
				}
				if leaseError != nil {
					<-slots
					slog.Warn("通知任务暂时无法读取")
					continue
				}
				// 获取执行容量后才租赁任务，避免排队消耗租约或慢速渠道阻塞其他租户。
				pending.Go(func() {
					defer func() { <-slots }()
					outcome := n.Sender.Send(ctx, lease.Config, lease.Message)
					work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					defer cancel()
					if n.DB.FinishNotification(work, lease, outcome) != nil {
						slog.Warn("通知回执未持久化，投递结果待核实")
					}
				})
			}
			if completedPage && len(tenants) < 100 {
				cursor = ""
			}
		} else {
			slog.Warn("通知控制面暂时不可用")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(200 * time.Millisecond):
		}
	}
	return nil
}

func (n *Notifier) Run(ctx context.Context) error {
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return n.consume(ctx) })
	group.Go(func() error { return n.deliver(ctx) })
	group.Go(func() error { return n.archiveRaw(ctx) })
	if n.ES != nil {
		group.Go(func() error { return n.resendRaw(ctx) })
	}
	return group.Wait()
}
