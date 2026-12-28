package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/notify"
	"github.com/kkx600/StarBeacon/internal/secrets"
	"github.com/kkx600/StarBeacon/internal/syslogdata"
)

const maxResendWindow = 31 * 24 * time.Hour

var ErrResendWindow = errors.New("补发时间须为整点，不晚于当前时间，且不超过 31 天")

// RawResend 是一次按时间段重新发送原文的执行情况。Reason 为 gap 时由平台发现缓冲溢出后自动创建。
type RawResend struct {
	ID         string     `json:"id"`
	Reason     string     `json:"reason"`
	Start      time.Time  `json:"start"`
	End        time.Time  `json:"end"`
	State      string     `json:"state"`
	Code       string     `json:"code,omitempty"`
	Events     int64      `json:"events"`
	Frames     int64      `json:"frames"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

// RawArchiveHour 对照一个小时内平台保存与已发送的事件数。Stored 由检索服务统计。
type RawArchiveHour struct {
	Hour   time.Time `json:"hour"`
	Stored int64     `json:"stored"`
	Sent   int64     `json:"sent"`
	Frames int64     `json:"frames"`
	Resent int64     `json:"resent"`
}

const resendColumns = `id,reason,window_start,window_end,state,code,events,frames,created_at,finished_at`

func scanResend(row pgx.CollectableRow) (v RawResend, err error) {
	err = row.Scan(&v.ID, &v.Reason, &v.Start, &v.End, &v.State, &v.Code, &v.Events, &v.Frames, &v.CreatedAt, &v.FinishedAt)
	return v, err
}

func rawArchiveChannel(ctx context.Context, tx pgx.Tx, actor model.Principal, channel string) error {
	if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
		return err
	}
	var id string
	return tx.QueryRow(ctx, `SELECT a.channel_id FROM raw_archive_cursors a JOIN notification_channels c ON c.tenant_id=a.tenant_id AND c.id=a.channel_id
		WHERE a.tenant_id=$1 AND a.channel_id=$2 AND c.streams ? 'raw_archive'`, actor.TenantID, channel).Scan(&id)
}

// RawArchiveHours 返回时间段内每小时已发送的数量，以及最近的补发记录。
func (p *Postgres) RawArchiveHours(ctx context.Context, actor model.Principal, channel string, start, end time.Time) (hours []RawArchiveHour, resends []RawResend, err error) {
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := rawArchiveChannel(ctx, tx, actor, channel); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT hour,events,frames,resent_events FROM raw_archive_hours WHERE tenant_id=$1 AND channel_id=$2 AND hour>=$3 AND hour<$4 ORDER BY hour`, actor.TenantID, channel, start, end)
		if err != nil {
			return err
		}
		if hours, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (v RawArchiveHour, err error) {
			err = row.Scan(&v.Hour, &v.Sent, &v.Frames, &v.Resent)
			return v, err
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT `+resendColumns+` FROM raw_archive_resends WHERE tenant_id=$1 AND channel_id=$2 ORDER BY created_at DESC,id LIMIT 20`, actor.TenantID, channel)
		if err != nil {
			return err
		}
		resends, err = pgx.CollectRows(rows, scanResend)
		return err
	})
	return hours, resends, err
}

// CreateRawResend 登记人工补发。同一渠道同时只进行一项，按整点划分，便于与逐小时对账对应。
func (p *Postgres) CreateRawResend(ctx context.Context, actor model.Principal, channel string, start, end time.Time, request string) (out RawResend, err error) {
	start, end = start.UTC(), end.UTC()
	if start.Truncate(time.Hour) != start || end.Truncate(time.Hour) != end || !end.After(start) || end.Sub(start) > maxResendWindow || start.After(time.Now()) {
		return out, ErrResendWindow
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := rawArchiveChannel(ctx, tx, actor, channel); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, actor.TenantID+"/raw-resend/"+channel); err != nil {
			return err
		}
		var busy bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM raw_archive_resends WHERE tenant_id=$1 AND channel_id=$2 AND reason='manual' AND state IN('queued','running'))`, actor.TenantID, channel).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `INSERT INTO raw_archive_resends(tenant_id,id,channel_id,reason,window_start,window_end,created_by) VALUES($1,$2,$3,'manual',$4,$5,$6) RETURNING `+resendColumns,
			actor.TenantID, RandomID("resend_"), channel, start, end, actor.ID)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, scanResend); err != nil {
			return err
		}
		// 整点重新统计，避免重复补发后数量累加，看起来像已经补齐。
		if _, err := tx.Exec(ctx, `UPDATE raw_archive_hours SET resent_events=0 WHERE tenant_id=$1 AND channel_id=$2 AND hour>=$3 AND hour<$4`, actor.TenantID, channel, start, end); err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, actor, "notifications.raw.resend", channel, request)
	})
	return out, err
}

func (p *Postgres) CancelRawResend(ctx context.Context, actor model.Principal, channel, id, request string) error {
	return p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := rawArchiveChannel(ctx, tx, actor, channel); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE raw_archive_resends SET state='cancelled',finished_at=clock_timestamp(),lease=NULL,lease_until=NULL
			WHERE tenant_id=$1 AND channel_id=$2 AND id=$3 AND state IN('queued','running')`, actor.TenantID, channel, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrConflict
		}
		return insertOperationAudit(ctx, tx, actor, "notifications.raw.cancel", channel, request)
	})
}

type RawResendLease struct {
	TenantID, Channel, ID, Token string
	Start, End                   time.Time
	Position                     []any
	Config                       notify.Config
}

func (p *Postgres) LeaseRawResend(ctx context.Context, tenant string, vault *secrets.Vault) (RawResendLease, error) {
	out := RawResendLease{TenantID: tenant, Token: Token()}
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var revision int64
		var position []byte
		err := tx.QueryRow(ctx, `WITH picked AS (
		 SELECT r.id,c.revision FROM raw_archive_resends r JOIN notification_channels c ON c.tenant_id=r.tenant_id AND c.id=r.channel_id
		 WHERE r.tenant_id=$1 AND r.state IN('queued','running') AND r.next_at<=now() AND (r.lease_until IS NULL OR r.lease_until<=now())
		 AND c.enabled AND c.streams ? 'raw_archive' AND (c.muted_until IS NULL OR c.muted_until<=now())
		 ORDER BY r.next_at,r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED)
		 UPDATE raw_archive_resends r SET state='running',lease=$2,lease_until=now()+interval '60 seconds' FROM picked
		 WHERE r.tenant_id=$1 AND r.id=picked.id RETURNING r.channel_id,r.id,r.window_start,r.window_end,r.position,picked.revision`,
			tenant, out.Token).Scan(&out.Channel, &out.ID, &out.Start, &out.End, &position, &revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(position, &out.Position); err != nil {
			return err
		}
		out.Config, err = notificationConfig(ctx, tx, vault, tenant, out.Channel, revision)
		return err
	})
	return out, err
}

type RawResendProgress struct {
	Position []any
	Hours    map[time.Time]int64
	Frames   int64
	Code     string
	Done     bool
}

func (p *Postgres) AdvanceRawResend(ctx context.Context, lease RawResendLease, result RawResendProgress) error {
	position, err := json.Marshal(result.Position)
	if err != nil {
		return err
	}
	if result.Position == nil {
		position = []byte("[]")
	}
	var events int64
	for _, count := range result.Hours {
		events += count
	}
	return p.TenantTx(ctx, lease.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE raw_archive_resends SET position=$4,events=events+$5,frames=frames+$6,code=$7,
		 state=CASE WHEN $8 THEN 'completed' ELSE state END,finished_at=CASE WHEN $8 THEN clock_timestamp() END,lease=NULL,lease_until=NULL,
		 next_at=now()+CASE WHEN $7='' THEN interval '0 seconds' ELSE interval '15 seconds' END
		 WHERE tenant_id=$1 AND id=$2 AND lease=$3 AND state='running'`, lease.TenantID, lease.ID, lease.Token, position, events, result.Frames, result.Code, result.Done)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		for hour, count := range result.Hours {
			if _, err := tx.Exec(ctx, `INSERT INTO raw_archive_hours AS h(tenant_id,channel_id,hour,resent_events) VALUES($1,$2,$3,$4)
				ON CONFLICT(tenant_id,channel_id,hour) DO UPDATE SET resent_events=h.resent_events+excluded.resent_events`, lease.TenantID, lease.Channel, hour, count); err != nil {
				return err
			}
		}
		if !result.Done {
			return nil
		}
		// 自动补发全部完成后，不再提示可能有缺口。
		_, err = tx.Exec(ctx, `UPDATE raw_archive_cursors SET gap_possible=false WHERE tenant_id=$1 AND channel_id=$2
			AND NOT EXISTS(SELECT 1 FROM raw_archive_resends WHERE tenant_id=$1 AND channel_id=$2 AND reason='gap' AND state<>'completed')`, lease.TenantID, lease.Channel)
		return err
	})
}

// RawCheckpoint 是待发给接收端的一小时核对数量。
type RawCheckpoint struct {
	Hour           time.Time
	Events, Frames int64
}

// RawCheckpoints 取出已经结束且还没有告知接收端的小时。留出十分钟，等迟到的批次写完。
func (p *Postgres) RawCheckpoints(ctx context.Context, tenant, channel string) (out []RawCheckpoint, err error) {
	err = p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT hour,events,frames FROM raw_archive_hours WHERE tenant_id=$1 AND channel_id=$2 AND checkpoint_at IS NULL AND events>0
			AND hour<now()-interval '70 minutes' ORDER BY hour LIMIT 24`, tenant, channel)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RawCheckpoint])
		return err
	})
	return out, err
}

func (p *Postgres) FinishRawCheckpoints(ctx context.Context, tenant, channel string, hours []time.Time) error {
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE raw_archive_hours SET checkpoint_at=clock_timestamp() WHERE tenant_id=$1 AND channel_id=$2 AND hour=ANY($3)`, tenant, channel, hours)
		return err
	})
}

var rawPattern = strings.Join([]string{contract.SearchIndex("alerts"), contract.SearchIndex("context"), contract.SearchIndex("logs")}, ",")

// rawFilter 选出来自采集器的原始记录。平台自己生成的会话分段等没有对应的原文。
func rawFilter(tenant string, start, end time.Time) map[string]any {
	stamp := func(at time.Time) string { return at.UTC().Format(time.RFC3339Nano) }
	return map[string]any{"bool": map[string]any{
		"filter":   []any{map[string]any{"term": map[string]string{"tenant_id": tenant}}, map[string]any{"range": map[string]any{"received_at": map[string]string{"gte": stamp(start), "lt": stamp(end)}}}},
		"must_not": []any{map[string]any{"prefix": map[string]string{"event.dataset": "starbeacon."}}},
	}}
}

// RawEventCounts 按小时统计平台保存的原始记录数。
func (s *Elasticsearch) RawEventCounts(ctx context.Context, tenant string, start, end time.Time) (map[time.Time]int64, error) {
	body, err := json.Marshal(map[string]any{"size": 0, "track_total_hits": false, "query": rawFilter(tenant, start, end),
		"aggs": map[string]any{"hours": map[string]any{"date_histogram": map[string]any{"field": "received_at", "fixed_interval": "1h", "min_doc_count": 1}}}})
	if err != nil {
		return nil, err
	}
	res, err := s.API.Search(s.API.Search.WithIndex(rawPattern), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithIgnoreUnavailable(true), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
	var result struct {
		Aggregations struct {
			Hours struct {
				Buckets []struct {
					Key   int64 `json:"key"`
					Count int64 `json:"doc_count"`
				} `json:"buckets"`
			} `json:"hours"`
		} `json:"aggregations"`
	}
	if err := response(res, err, &result); err != nil {
		return nil, err
	}
	out := map[time.Time]int64{}
	for _, bucket := range result.Aggregations.Hours.Buckets {
		out[time.UnixMilli(bucket.Key).UTC()] = bucket.Count
	}
	return out, nil
}

// RawEvents 按接收时间顺序读取一页原始记录，position 为上一页最后一条的位置。
func (s *Elasticsearch) RawEvents(ctx context.Context, tenant string, start, end time.Time, position []any, size int) (records []notify.RawRecord, next []any, err error) {
	query := map[string]any{"size": size, "track_total_hits": false, "query": rawFilter(tenant, start, end),
		"_source": []string{"event_id", "sensor_id", "sensor_registration_id", "source_generation_id", "sequence", "observed_at", "received_at", "event.dataset", "event.original", "record"},
		"sort":    []any{map[string]any{"received_at": map[string]string{"order": "asc", "format": "strict_date_optional_time_nanos", "numeric_type": "date_nanos"}}, map[string]any{"event_id": "asc"}}}
	if len(position) > 0 {
		query["search_after"] = position
	}
	body, err := json.Marshal(query)
	if err != nil {
		return nil, nil, err
	}
	res, err := s.API.Search(s.API.Search.WithIndex(rawPattern), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithIgnoreUnavailable(true), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
	var result struct {
		Hits struct {
			Hits []struct {
				Index  string `json:"_index"`
				Sort   []any  `json:"sort"`
				Source struct {
					model.Alert
					Record *syslogdata.Record `json:"record"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := response(res, err, &result); err != nil {
		return nil, nil, err
	}
	for _, hit := range result.Hits.Hits {
		index, err := contract.ParseEventIndex(hit.Index)
		if err != nil {
			return nil, nil, err
		}
		v := hit.Source
		record := notify.RawRecord{SensorID: v.SensorID, Registration: v.RegistrationID, EventID: v.EventID, Generation: v.SourceGenerationID, Sequence: v.Sequence, Stream: index.Stream,
			Format: "suricata.eve.v1", ObservedAt: v.ObservedAt, ReceivedAt: v.ReceivedAt, Payload: []byte(v.Event.Original)}
		switch {
		case v.Record != nil:
			if record.Payload, err = base64.StdEncoding.DecodeString(v.Record.RawBase64); err != nil || syslogdata.Hash(record.Payload) != v.Record.RawSHA256 {
				return nil, nil, errors.New("日志原文与摘要不一致")
			}
			record.Format, record.Generation, record.SourceID, record.Sequence, record.ObservedAt = v.Record.Binding.Format, v.Record.SourceEpoch, v.Record.Binding.SourceID, v.Record.SourceSequence, v.Record.ObservedAt
		case strings.HasPrefix(v.Event.Dataset, "设备告警 · "):
			device, err := contract.ReadDeviceAlertRecord(record.Payload)
			if err != nil {
				return nil, nil, err
			}
			record.Format, record.Payload, record.SourceID = contract.DeviceAlertSchema, device.Alert.Raw, device.PluginID
		}
		records = append(records, record)
		next = hit.Sort
	}
	return records, next, nil
}
