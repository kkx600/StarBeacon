package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

func (w *Indexer) sampleAlertPipeline(ctx context.Context, stream, index, batch string, docs []model.Alert) store.PipelineProbe {
	if stream != "alerts" || w.DB == nil || len(docs) == 0 {
		return store.PipelineProbe{}
	}
	fact := docs[0]
	call, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	picked, err := w.DB.SampleAlertPipeline(call, index, batch, fact)
	if err != nil && ctx.Err() == nil {
		slog.Warn("告警处理性能样本未登记")
	}
	if !picked || err != nil {
		return store.PipelineProbe{}
	}
	return store.PipelineProbe{TenantID: fact.TenantID, EventID: fact.EventID, Index: index}
}

func (w *Indexer) pipelineSearchLoop(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var after string
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		call, cancel := context.WithTimeout(ctx, 3*time.Second)
		tenants, err := w.DB.NotificationTenants(call, after)
		cancel()
		if err != nil {
			continue
		}
		if len(tenants) == 0 {
			after = ""
			continue
		}
		for _, tenant := range tenants[:min(8, len(tenants))] {
			after = tenant
			call, cancel := context.WithTimeout(ctx, 2*time.Second)
			w.confirmPipelineSample(call, tenant)
			cancel()
			if ctx.Err() != nil {
				return nil
			}
		}
	}
}

func (w *Indexer) confirmPipelineSample(ctx context.Context, tenant string) {
	probe, err := w.DB.ClaimPipelineProbe(ctx, tenant)
	if err != nil || probe.EventID == "" {
		return
	}
	visible, err := w.ES.PipelineSearchVisible(ctx, probe)
	if err == nil && visible {
		if err := w.DB.ConfirmPipelineSearch(ctx, probe); err != nil && ctx.Err() == nil {
			slog.Warn("告警实际可检索的时间未记录")
		}
	}
}
