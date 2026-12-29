package store

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
)

func (p *Postgres) OverviewInventory(ctx context.Context, tenant string) (analytics.Inventory, error) {
	var out analytics.Inventory
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var assets, groups, networks, sensors, online, offline, disabled int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE kind='assets'),count(*) FILTER(WHERE kind='groups'),count(*) FILTER(WHERE kind='networks') FROM inventory_objects WHERE tenant_id=$1`, tenant).Scan(&assets, &groups, &networks); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE active AND last_seen>=now()-interval '35 seconds'),count(*) FILTER(WHERE active AND (last_seen IS NULL OR last_seen<now()-interval '35 seconds')),count(*) FILTER(WHERE NOT active) FROM sensors WHERE tenant_id=$1`, tenant).Scan(&sensors, &online, &offline, &disabled); err != nil {
			return err
		}
		out = analytics.Inventory{Assets: strconv.FormatInt(assets, 10), Groups: strconv.FormatInt(groups, 10), Networks: strconv.FormatInt(networks, 10), Sensors: strconv.FormatInt(sensors, 10), Online: strconv.FormatInt(online, 10), Offline: strconv.FormatInt(offline, 10), Disabled: strconv.FormatInt(disabled, 10)}
		return nil
	})
	return out, err
}

// OverviewDataThrough 核对全部启用探针的数据是否已经入库。在线且没有积压的探针，心跳之前的数据都已送达。
func (p *Postgres) OverviewDataThrough(ctx context.Context, tenant string, end time.Time) (*analytics.DataThrough, error) {
	var sensors []analytics.SensorDelivery
	var indexed time.Time
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		// 旧版采集器只上报积压条数，时刻按心跳前十分钟估计。
		rows, err := tx.Query(ctx, `SELECT id,name,last_seen>=now()-interval '35 seconds',
			CASE WHEN last_seen<now()-interval '35 seconds' OR COALESCE(health->>'wal_pending','0')='0' THEN last_seen
			 WHEN pg_input_is_valid(health->>'wal_oldest_at','timestamptz') THEN LEAST(last_seen,(health->>'wal_oldest_at')::timestamptz)
			 ELSE last_seen-interval '10 minutes' END AS through
			FROM sensors WHERE tenant_id=$1 AND active AND last_seen IS NOT NULL ORDER BY through,id`, tenant)
		if err != nil {
			return err
		}
		if sensors, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (analytics.SensorDelivery, error) {
			var v analytics.SensorDelivery
			return v, r.Scan(&v.ID, &v.Name, &v.Online, &v.At)
		}); err != nil {
			return err
		}
		// 每分钟抽取一条告警核对从接收到可检索的过程，最早一条还不能检索的时间就是平台处理到的位置。
		return tx.QueryRow(ctx, `SELECT COALESCE(min(ingress_at),now()) FROM alert_pipeline_samples
			WHERE tenant_id=$1 AND searchable_at IS NULL AND NOT rejected AND ingress_at>now()-interval '1 day'`, tenant).Scan(&indexed)
	})
	if err != nil {
		return nil, err
	}
	return analytics.MergeDelivery(end, sensors, indexed), nil
}

func (s *Elasticsearch) OverviewEvents(ctx context.Context, tenant string, w analytics.Window) (analytics.Events, error) {
	body, err := analytics.Query(tenant, w)
	if err != nil {
		return analytics.Events{}, err
	}
	res, err := s.API.Search(s.API.Search.WithIndex(contract.SearchIndex("alerts")), s.API.Search.WithBody(bytes.NewReader(body)), s.API.Search.WithIgnoreUnavailable(true), s.API.Search.WithAllowNoIndices(true), s.API.Search.WithAllowPartialSearchResults(false), s.API.Search.WithContext(ctx))
	var raw json.RawMessage
	if err = response(res, err, &raw); err != nil {
		return analytics.Events{}, err
	}
	return analytics.Decode(raw, w)
}
