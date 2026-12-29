package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/datasource"
	"github.com/kkx600/StarBeacon/internal/transport"
)

type DataSourceBatch struct {
	AlreadyDelivered bool
	entries          []sourceBatchEntry
}

type sourceBatchEntry struct {
	id, kind  string
	samples   []datasource.Sample
	periods   []contract.DeviceAlertPeriod
	deviceIDs []string
}

type sourceAdmission struct {
	datasource.Source
	binding string
	bucket  datasource.Bucket
}

// ReserveDataSources 在认证与路由检查后、持久队列发布前执行整批准入。
// 同一封签批次的网络重试共用一次扣额，未登记来源保留原接收路径。
func (p *Postgres) ReserveDataSources(ctx context.Context, identity transport.SensorIdentity, batch *sensorv1.EventBatch) (out DataSourceBatch, err error) {
	records := make(map[datasource.Key][]*sensorv1.EventRecord)
	keys := []string{}
	for _, record := range batch.Records {
		key := datasource.RecordKey(record)
		if !key.Valid() {
			return out, datasource.ErrInput
		}
		if len(records[key]) == 0 {
			keys = append(keys, key.Kind+"/"+key.SourceKey)
		}
		records[key] = append(records[key], record)
	}
	err = p.TenantTx(ctx, identity.TenantID, func(tx pgx.Tx) error {
		charged, delivered, sources, now, err := readAdmission(ctx, tx, identity, batch.BatchId, keys)
		if err != nil {
			return err
		}
		if delivered {
			out.AlreadyDelivered = true
			return nil
		}
		if len(sources) == 0 {
			return nil
		}
		for _, source := range sources {
			entry, err := admitSource(ctx, tx, identity.TenantID, source, batch, records[source.Key], now, slices.Contains(charged, source.ID))
			if err != nil {
				return err
			}
			out.entries = append(out.entries, entry)
			if !slices.Contains(charged, source.ID) {
				charged = append(charged, source.ID)
			}
		}
		// 回执只防止重发的批次重复扣额和计数，每批一行。断线重发通常只隔数秒，保留 30 分钟，使这张表和它的随机主键能留在数据库缓存中；
		// 过期后重发只会在来源质量中多计一次，事件按标识幂等写入。
		_, err = tx.Exec(ctx, `INSERT INTO ingest_source_receipts(tenant_id,batch_id,sensor_id,registration_id,source_ids,expires_at)
			VALUES($1,$2,$3,$4,$5,now()+interval '30 minutes')
			ON CONFLICT(tenant_id,batch_id) DO UPDATE SET source_ids=EXCLUDED.source_ids,expires_at=EXCLUDED.expires_at`,
			identity.TenantID, batch.BatchId, identity.SensorID, identity.RegistrationID, charged)
		return err
	})
	return out, err
}

// readAdmission 在一次往返内取得批次锁、既有回执、来源和当前时间。时间在取得全部行锁之后读取。
func readAdmission(ctx context.Context, tx pgx.Tx, id transport.SensorIdentity, batchID string, keys []string) (charged []string, delivered bool, sources []sourceAdmission, now time.Time, err error) {
	var queries pgx.Batch
	// 准入回执随发布后的回执事务一起落盘，此处不单独等待刷盘。进程中断时扣额与回执一同撤销。
	queries.Queue(`SET LOCAL synchronous_commit=off`)
	queries.Queue(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, id.TenantID+"/ingest/"+batchID)
	queries.Queue(`SELECT source_ids,delivered_at IS NOT NULL FROM ingest_source_receipts WHERE tenant_id=$1 AND batch_id=$2 AND sensor_id=$3 AND registration_id=$4 FOR UPDATE`,
		id.TenantID, batchID, id.SensorID, id.RegistrationID)
	queries.Queue(`SELECT `+dataSourceColumns+`,binding_sha256,token_at,event_tokens,byte_tokens FROM ingest_sources
		WHERE tenant_id=$1 AND sensor_id=$2 AND registration_id=$3 AND state<>'draft' AND (kind||'/'||source_key)=ANY($4) ORDER BY id FOR UPDATE`,
		id.TenantID, id.SensorID, id.RegistrationID, keys)
	queries.Queue(`SELECT clock_timestamp()`)
	results := tx.SendBatch(ctx, &queries)
	defer func() {
		if closed := results.Close(); err == nil {
			err = closed
		}
	}()
	for range 2 {
		if _, err = results.Exec(); err != nil {
			return
		}
	}
	if err = results.QueryRow().Scan(&charged, &delivered); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return
	}
	rows, err := results.Query()
	if err != nil {
		return
	}
	if sources, err = scanAdmissionSources(rows); err != nil {
		return
	}
	err = results.QueryRow().Scan(&now)
	return
}

func scanAdmissionSources(rows pgx.Rows) ([]sourceAdmission, error) {
	defer rows.Close()
	var result []sourceAdmission
	for rows.Next() {
		var s sourceAdmission
		var updated *time.Time
		if err := rows.Scan(append(sourceTargets(&s.Source), &s.binding, &updated, &s.bucket.Events, &s.bucket.Bytes)...); err != nil {
			return nil, err
		}
		if updated != nil {
			s.bucket.At = *updated
		}
		result = append(result, s)
	}
	return result, rows.Err()
}

func admitSource(ctx context.Context, tx pgx.Tx, tenant string, source sourceAdmission, batch *sensorv1.EventBatch, records []*sensorv1.EventRecord, now time.Time, charged bool) (sourceBatchEntry, error) {
	entry := sourceBatchEntry{id: source.ID, kind: source.Kind, samples: make([]datasource.Sample, 0, len(records))}
	if source.State == datasource.Paused {
		return entry, &datasource.Delay{Key: source.Key, Reason: "paused"}
	}
	if source.Kind == datasource.Device {
		err := registeredDeviceSource(ctx, tx, tenant, source.Source, source.binding)
		if errors.Is(err, datasource.ErrProof) {
			return entry, &datasource.Delay{Key: source.Key, Reason: "binding"}
		}
		if err != nil {
			return entry, err
		}
	}
	var bytes int64
	for _, record := range records {
		if record.PayloadSchema == contract.AlertPeriodSchema {
			period, err := contract.ReadAlertPeriod(record.Payload)
			if err != nil || period.Period.End.After(now) {
				return entry, datasource.ErrInput
			}
			entry.periods = append(entry.periods, period)
			bytes += int64(len(record.Payload))
			continue
		}
		sample, err := datasource.Observe(source.Kind, batch, record)
		if err != nil {
			return entry, err
		}
		if source.Kind == datasource.Syslog && (sample.Binding != source.binding || sample.Domain != source.NetworkDomain) {
			return entry, &datasource.Delay{Key: source.Key, Reason: "binding"}
		}
		bytes += sample.Bytes
		entry.samples = append(entry.samples, sample)
		if source.Kind == datasource.Device {
			entry.deviceIDs = append(entry.deviceIDs, record.EventId)
		}
	}
	if charged {
		return entry, nil
	}
	bucket, allowed := source.bucket.Take(source.Quota, now, int64(len(records)), bytes)
	if !allowed {
		return entry, &datasource.Delay{Key: source.Key, Reason: "quota"}
	}
	_, err := tx.Exec(ctx, `UPDATE ingest_sources SET token_at=$3,event_tokens=$4,byte_tokens=$5 WHERE tenant_id=$1 AND id=$2`,
		tenant, source.ID, bucket.At, bucket.Events, bucket.Bytes)
	return entry, err
}

// FinishDataSources 只计入队列已经确认的数据。回执和聚合在同一事务提交。
func (p *Postgres) FinishDataSources(ctx context.Context, identity transport.SensorIdentity, batch *sensorv1.EventBatch, accepted DataSourceBatch, received time.Time) error {
	if len(accepted.entries) == 0 {
		return nil
	}
	return p.TenantTx(ctx, identity.TenantID, func(tx pgx.Tx) error {
		// 事件已经由队列持久保存，这里只登记来源质量的计数和序号。提交时不等待刷盘，断电最多少计最后不到一秒的批次。
		// 设备告警的时段清单用于核对告警是否送齐，仍然等待。
		if !slices.ContainsFunc(accepted.entries, func(entry sourceBatchEntry) bool { return len(entry.periods)+len(entry.deviceIDs) > 0 }) {
			if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit=off`); err != nil {
				return err
			}
		}
		var delivered *time.Time
		if err := tx.QueryRow(ctx, `SELECT delivered_at FROM ingest_source_receipts WHERE tenant_id=$1 AND batch_id=$2 AND sensor_id=$3 AND registration_id=$4 FOR UPDATE`,
			identity.TenantID, batch.BatchId, identity.SensorID, identity.RegistrationID).Scan(&delivered); err != nil {
			return err
		}
		if delivered != nil {
			return nil
		}
		for _, entry := range accepted.entries {
			// 按相同顺序锁定来源，避免并发批次覆盖相同日期的指标。
			var id string
			if err := tx.QueryRow(ctx, `SELECT id FROM ingest_sources WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, identity.TenantID, entry.id).Scan(&id); err != nil {
				return err
			}
			if batch.StreamId == "alerts" {
				if err := saveAlertDelivery(ctx, tx, identity, entry, received); err != nil {
					return err
				}
			}
			if len(entry.samples) == 0 {
				continue
			}
			if err := recordSourceQuality(ctx, tx, identity.TenantID, batch.StreamId, entry, received); err != nil {
				return err
			}
		}
		// 到期时间带索引，这里不改写，避免每批产生两份索引项。
		_, err := tx.Exec(ctx, `UPDATE ingest_source_receipts SET delivered_at=$3 WHERE tenant_id=$1 AND batch_id=$2`,
			identity.TenantID, batch.BatchId, received)
		return err
	})
}

func recordSourceQuality(ctx context.Context, tx pgx.Tx, tenant, stream string, entry sourceBatchEntry, received time.Time) error {
	var quality datasource.Quality
	day := received.UTC().Format(time.DateOnly)
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT metrics FROM ingest_source_quality WHERE tenant_id=$1 AND source_id=$2 AND arrival_day=$3::date`, tenant, entry.id, day).Scan(&raw)
	if err == nil {
		if err := json.Unmarshal(raw, &quality); err != nil {
			return err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	positions := map[string]*datasource.Position{}
	for _, sample := range entry.samples {
		pos := positions[sample.Epoch]
		if pos == nil {
			pos, err = readSourcePosition(ctx, tx, tenant, entry.id, stream, sample.Epoch)
			if err != nil {
				return err
			}
			positions[sample.Epoch] = pos
		}
		pos.Count(&quality, entry.kind, sample, received)
	}
	for epoch, position := range positions {
		if _, err := tx.Exec(ctx, `INSERT INTO ingest_source_positions(tenant_id,source_id,stream_id,epoch,high_sequence,recent_mask,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,now()+interval '30 days') ON CONFLICT(tenant_id,source_id,stream_id,epoch)
			DO UPDATE SET high_sequence=EXCLUDED.high_sequence,recent_mask=EXCLUDED.recent_mask,expires_at=EXCLUDED.expires_at`,
			tenant, entry.id, stream, epoch, strconv.FormatUint(position.High, 10), strconv.FormatUint(position.Mask, 10)); err != nil {
			return err
		}
	}
	raw, err = json.Marshal(quality)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO ingest_source_quality(tenant_id,source_id,arrival_day,metrics,expires_at)
		VALUES($1,$2,$3::date,$4,($3::date+interval '90 days') AT TIME ZONE 'UTC')
		ON CONFLICT(tenant_id,source_id,arrival_day) DO UPDATE SET metrics=EXCLUDED.metrics`, tenant, entry.id, day, raw)
	return err
}

func readSourcePosition(ctx context.Context, tx pgx.Tx, tenant, id, stream, epoch string) (*datasource.Position, error) {
	var rawSeq, rawMask string
	err := tx.QueryRow(ctx, `SELECT high_sequence,recent_mask FROM ingest_source_positions WHERE tenant_id=$1 AND source_id=$2 AND stream_id=$3 AND epoch=$4`,
		tenant, id, stream, epoch).Scan(&rawSeq, &rawMask)
	if errors.Is(err, pgx.ErrNoRows) {
		return &datasource.Position{}, nil
	}
	if err != nil {
		return nil, err
	}
	high, highErr := strconv.ParseUint(rawSeq, 10, 64)
	mask, maskErr := strconv.ParseUint(rawMask, 10, 64)
	if highErr != nil || maskErr != nil || high == 0 || mask&1 != 1 {
		return nil, fmt.Errorf("来源质量水位无效")
	}
	return &datasource.Position{High: high, Mask: mask}, nil
}
