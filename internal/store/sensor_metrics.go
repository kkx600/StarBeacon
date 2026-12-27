package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/hostmetrics"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/transport"
)

// ErrSensorMetricsRange 表示查询范围不符合要求。
var ErrSensorMetricsRange = errors.New("时间范围须在最近 30 天内，跨度不超过 7 天")

const (
	metricHistoryLimit = 60
	metricPoints       = 360
	metricRange        = 7 * 24 * time.Hour
	// 与迁移中 sensor_metrics.expires_at 的默认值一致。
	sensorMetricRetention = 30 * 24 * time.Hour
)

type sensorMetricRow struct {
	minute time.Time
	raw    []byte
}

// takeSensorMetrics 取出心跳携带的分钟样本。运行数据只供展示，不合格的样本直接丢弃，
// 探针时钟偏差等问题不能中断心跳和控制连接。
func takeSensorMetrics(h *model.HostHealth, now time.Time) ([]sensorMetricRow, error) {
	if h.Metrics != nil && !h.Metrics.Valid(now) {
		h.Metrics = nil
	}
	history := h.MetricHistory[:min(len(h.MetricHistory), metricHistoryLimit)]
	h.MetricHistory = nil
	rows := make([]sensorMetricRow, 0, len(history))
	for _, sample := range history {
		if !sample.Valid(now) || !sample.At.Equal(sample.At.Truncate(time.Minute)) || sample.At.Before(now.Add(-sensorMetricRetention)) {
			continue
		}
		raw, err := json.Marshal(sample)
		if err != nil {
			return nil, err
		}
		rows = append(rows, sensorMetricRow{sample.At.UTC(), raw})
	}
	return rows, nil
}

func recordSensorMetrics(ctx context.Context, tx pgx.Tx, id transport.SensorIdentity, rows []sensorMetricRow) error {
	if len(rows) == 0 {
		return nil
	}
	minutes, samples := make([]time.Time, len(rows)), make([]string, len(rows))
	for i, row := range rows {
		minutes[i], samples[i] = row.minute, string(row.raw)
	}
	// 确认丢失后会重发同一分钟，以首次入库的为准。
	_, err := tx.Exec(ctx, `INSERT INTO sensor_metrics(tenant_id,sensor_id,registration_id,minute,sample)
	 SELECT $1,$2,$3,v.minute,v.sample::jsonb FROM unnest($4::timestamptz[],$5::text[]) AS v(minute,sample)
	 ON CONFLICT DO NOTHING`, id.TenantID, id.SensorID, id.RegistrationID, minutes, samples)
	return err
}

// SensorMetrics 是某个探针的运行数据趋势，StepSeconds 为每个点覆盖的时长。
type SensorMetrics struct {
	SensorID    string               `json:"sensor_id"`
	StepSeconds int                  `json:"step_seconds"`
	Items       []hostmetrics.Sample `json:"items"`
}

func (p *Postgres) SensorMetrics(ctx context.Context, tenant, sensor string, start, end time.Time) (SensorMetrics, error) {
	out := SensorMetrics{SensorID: sensor, Items: []hostmetrics.Sample{}}
	now := time.Now()
	if !contract.ValidID(sensor) || !start.Before(end) || end.Sub(start) > metricRange || start.Before(now.Add(-sensorMetricRetention-time.Hour)) || end.After(now.Add(5*time.Minute)) {
		return out, ErrSensorMetricsRange
	}
	step := time.Minute
	for _, candidate := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute} {
		if step = candidate; end.Sub(start)/candidate <= metricPoints {
			break
		}
	}
	out.StepSeconds = int(step / time.Second)
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sensors WHERE tenant_id=$1 AND id=$2)`, tenant, sensor).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return pgx.ErrNoRows
		}
		// 重新注册后仍展示同一探针的历史，注册代次只用于区分写入来源。
		rows, err := tx.Query(ctx, `SELECT sample FROM sensor_metrics WHERE tenant_id=$1 AND sensor_id=$2 AND minute>=$3 AND minute<$4 ORDER BY minute`,
			tenant, sensor, start, end)
		if err != nil {
			return err
		}
		defer rows.Close()
		var samples []hostmetrics.Sample
		for rows.Next() {
			var raw []byte
			var sample hostmetrics.Sample
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &sample); err != nil {
				return err
			}
			samples = append(samples, sample)
		}
		out.Items = hostmetrics.Reduce(samples, step)
		return rows.Err()
	})
	return out, err
}
