package worker

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/store"
)

// sampledMinutes 记录本进程已尝试登记的分钟。每租户每分钟只需一条样本，其余告警批次不必再访问数据库。
type sampledMinutes struct {
	mu     sync.Mutex
	owners map[string]string
}

// claim 只允许每分钟的首个批次登记，同一批次重投时仍可继续原来的样本。
func (s *sampledMinutes) claim(minute, batch string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if owner, seen := s.owners[minute]; seen {
		return owner == batch
	}
	if len(s.owners) >= 4096 || s.owners == nil {
		s.owners = make(map[string]string)
	}
	s.owners[minute] = batch
	return true
}

func (w *Indexer) sampleAlertPipeline(ctx context.Context, stream, index, batch string, docs []model.Alert) store.PipelineProbe {
	if stream != "alerts" || w.DB == nil || len(docs) == 0 {
		return store.PipelineProbe{}
	}
	fact := docs[0]
	minute := fact.TenantID + "/" + strconv.FormatInt(fact.ReceivedAt.Unix()/60, 10)
	if !w.samples.claim(minute, batch) {
		return store.PipelineProbe{}
	}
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
