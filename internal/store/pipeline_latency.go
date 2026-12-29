package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/packetanalysis"
)

type PipelineProbe struct{ TenantID, Index, EventID string }

// SampleAlertPipeline 每租户每接收分钟保留一条稳定告警。重试不能替换原始计时及索引绑定。
func (p *Postgres) SampleAlertPipeline(ctx context.Context, index, batch string, alert model.Alert) (bool, error) {
	var registered bool
	var flow []byte
	if contract.ValidID(alert.RegistrationID) {
		var connection struct {
			VLANs []uint16 `json:"vlan"`
		}
		src, e1 := netip.ParseAddr(alert.Source.IP)
		dst, e2 := netip.ParseAddr(alert.Destination.IP)
		if e1 == nil && e2 == nil && json.Unmarshal([]byte(alert.Event.Original), &connection) == nil {
			tuple := packetanalysis.CaptureFlow{Source: netip.AddrPortFrom(src.Unmap(), alert.Source.Port),
				Destination: netip.AddrPortFrom(dst.Unmap(), alert.Destination.Port), Transport: alert.Network.Transport, VLANs: connection.VLANs}
			if tuple.Valid() {
				flow, _ = json.Marshal(tuple)
			}
		}
	}
	err := p.TenantTx(ctx, alert.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO alert_pipeline_samples
		 (tenant_id,event_id,batch_id,sensor_id,registration_id,index_name,sample_minute,source_event_at,source_observed_at,ingress_at,source_flow)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`, alert.TenantID, alert.EventID, batch, alert.SensorID,
			alert.RegistrationID, index, alert.ReceivedAt.Truncate(time.Minute), alert.Timestamp, alert.ObservedAt, alert.ReceivedAt, flow)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM alert_pipeline_samples
		 WHERE tenant_id=$1 AND event_id=$2 AND batch_id=$3 AND index_name=$4)`,
			alert.TenantID, alert.EventID, batch, index).Scan(&registered)
	})
	return registered, err
}

func (p *Postgres) ObservePipelineWrite(ctx context.Context, probe PipelineProbe, written, rejected bool) error {
	return p.TenantTx(ctx, probe.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE alert_pipeline_samples SET
		 written_at=CASE WHEN $4 THEN clock_timestamp() END,
		 next_probe_at=CASE WHEN $4 THEN clock_timestamp() END,
		 rejected=$5,first_failure_at=CASE WHEN NOT $4 THEN COALESCE(first_failure_at,clock_timestamp()) ELSE first_failure_at END
		 WHERE tenant_id=$1 AND event_id=$2 AND index_name=$3 AND written_at IS NULL AND NOT rejected`,
			probe.TenantID, probe.EventID, probe.Index, written, rejected)
		return err
	})
}

// ClaimPipelineProbe 短周期公平取样，读不到时等待常规 refresh，避免为测量触发刷新。
func (p *Postgres) ClaimPipelineProbe(ctx context.Context, tenant string) (PipelineProbe, error) {
	probe := PipelineProbe{TenantID: tenant}
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `WITH picked AS (SELECT event_id FROM alert_pipeline_samples
		 WHERE tenant_id=$1 AND expires_at<=now() ORDER BY expires_at LIMIT 32 FOR UPDATE SKIP LOCKED)
		 DELETE FROM alert_pipeline_samples s USING picked WHERE s.tenant_id=$1 AND s.event_id=picked.event_id`, tenant); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `WITH picked AS (SELECT event_id FROM alert_pipeline_samples
		 WHERE tenant_id=$1 AND next_probe_at<=clock_timestamp() AND searchable_at IS NULL AND written_at>now()-interval '5 minutes'
		 ORDER BY next_probe_at,event_id LIMIT 1 FOR UPDATE SKIP LOCKED)
		 UPDATE alert_pipeline_samples s SET next_probe_at=clock_timestamp()+interval '2 seconds'
		 FROM picked WHERE s.tenant_id=$1 AND s.event_id=picked.event_id RETURNING s.event_id,s.index_name`, tenant).Scan(&probe.EventID, &probe.Index)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return probe, err
}

func (p *Postgres) ConfirmPipelineSearch(ctx context.Context, probe PipelineProbe) error {
	return p.TenantTx(ctx, probe.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE alert_pipeline_samples SET searchable_at=clock_timestamp(),next_probe_at=NULL
		 WHERE tenant_id=$1 AND event_id=$2 AND index_name=$3 AND written_at IS NOT NULL AND searchable_at IS NULL`,
			probe.TenantID, probe.EventID, probe.Index)
		return err
	})
}

// PipelineSearchVisible 使用同租户告警的真实索引搜索。实时 GET 或整批写入响应均不能替代查询。
func (s *Elasticsearch) PipelineSearchVisible(ctx context.Context, probe PipelineProbe) (bool, error) {
	index, err := contract.ParseEventIndex(probe.Index)
	if err != nil || index.Stream != "alerts" || !contract.ValidID(probe.TenantID) || !contract.ValidID(probe.EventID) {
		return false, ErrPipelineQuery
	}
	filters := []any{map[string]any{"term": map[string]string{"tenant_id": probe.TenantID}},
		map[string]any{"term": map[string]string{"event_id": probe.EventID}}, map[string]any{"term": map[string]string{"event.kind": "alert"}}}
	body, err := json.Marshal(map[string]any{"size": 1, "_source": false, "query": map[string]any{"bool": map[string]any{"filter": filters}}})
	if err != nil {
		return false, err
	}
	var out struct {
		TimedOut bool                 `json:"timed_out"`
		Shards   struct{ Failed int } `json:"_shards"`
		Hits     struct {
			Items []struct {
				ID string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	search := s.API.Search
	res, err := search(search.WithContext(ctx), search.WithIndex(probe.Index), search.WithBody(bytes.NewReader(body)), search.WithAllowPartialSearchResults(false))
	if err := response(res, err, &out); err != nil {
		return false, err
	}
	if out.TimedOut || out.Shards.Failed > 0 {
		return false, errors.New("搜索可见性查询结果不完整")
	}
	return len(out.Hits.Items) == 1 && contract.DocumentServes(out.Hits.Items[0].ID, probe.EventID), nil
}
