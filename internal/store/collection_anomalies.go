package store

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/qualityevent"
)

// 已索引的质量事件不再变化。缓存读过的事件，总览每次刷新只向检索库补读新增部分，耗时不随历史增长。
const cachedCollectionEvents = 20_000

type collectionCache struct {
	mu      sync.Mutex
	tenants map[string]map[string]qualityevent.Event
	size    int
}

func (c *collectionCache) get(tenant string, ref collectionRef) (qualityevent.Event, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.tenants[tenant][ref.id]
	return e, ok && e.SensorID == ref.sensor && e.RegistrationID == ref.registration
}

func (c *collectionCache) put(tenant string, events []qualityevent.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tenants == nil || c.size+len(events) > cachedCollectionEvents {
		c.tenants, c.size = map[string]map[string]qualityevent.Event{}, 0
	}
	if len(events) > cachedCollectionEvents {
		return
	}
	known := c.tenants[tenant]
	if known == nil {
		known = make(map[string]qualityevent.Event, len(events))
		c.tenants[tenant] = known
	}
	c.size -= len(known)
	for _, e := range events {
		known[e.ID] = e
	}
	c.size += len(known)
}

type collectionRef struct {
	id, sensor, registration string
	created                  time.Time
}

func (r collectionRef) decode(doc model.Alert, tenant string) (qualityevent.Event, error) {
	e, err := qualityevent.Decode(doc)
	if err != nil || e.ID != r.id || e.SensorID != r.sensor || e.RegistrationID != r.registration ||
		e.TenantID != tenant || !e.CreatedAt.Truncate(time.Microsecond).Equal(r.created) {
		return qualityevent.Event{}, qualityevent.ErrEvent
	}
	return e, nil
}

// 以同一事务中的留存待办为目录。待索引记录读取冻结原文，已索引记录在同一检索快照中核对。
// 目录中缺少原文或分片不完整时整次查询失败，首页可以区分无记录和暂时无法统计。
func (p *Postgres) CollectionAnomalies(ctx context.Context, es *Elasticsearch, u model.Principal, q analytics.CollectionQuery) (analytics.CollectionPage, error) {
	var page analytics.CollectionPage
	if !u.HasAccess(model.ObserveAccess) || u.AssetScope() != "" {
		return page, model.ErrUnauthenticated
	}
	if !q.Normalize(time.Now()) {
		return page, analytics.ErrIncomplete
	}
	err := p.tenantTx(ctx, u.TenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, false, model.ErrUnauthenticated); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return model.ErrUnauthenticated
			}
			return err
		}
		var readings analytics.CollectionReadings
		if err := p.readCollectionHistory(ctx, tx, es, u.TenantID, q.End, &readings); err != nil {
			return err
		}
		page = readings.Page(q, u.TenantID)
		if q.Snapshot != "" && q.Snapshot != page.Snapshot {
			return ErrConflict
		}
		return nil
	})
	return page, err
}

func (p *Postgres) readCollectionHistory(ctx context.Context, tx pgx.Tx, es *Elasticsearch, tenant string, end time.Time, readings *analytics.CollectionReadings) error {
	cutoff := riskDBCutoff(end)
	rows, err := tx.Query(ctx, `SELECT id,sensor_id,registration_id,created_at,document FROM sensor_quality_outbox
WHERE tenant_id=$1 AND expires_at>now() AND created_at<$2 AND state<>'expired'`, tenant, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	needed := map[string]collectionRef{}
	start := cutoff
	for rows.Next() {
		var ref collectionRef
		var raw []byte
		if err := rows.Scan(&ref.id, &ref.sensor, &ref.registration, &ref.created, &raw); err != nil {
			return err
		}
		if len(raw) == 0 {
			if e, ok := p.collection.get(tenant, ref); ok {
				readings.Add(e, tenant, end)
				continue
			}
			needed[ref.id] = ref
			if ref.created.Before(start) {
				start = ref.created
			}
			continue
		}
		var doc model.Alert
		if json.Unmarshal(raw, &doc) != nil {
			return qualityevent.ErrEvent
		}
		e, err := ref.decode(doc, tenant)
		if err != nil {
			return err
		}
		readings.Add(e, tenant, end)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(needed) > 0 {
		if es == nil {
			return analytics.ErrIncomplete
		}
		found := make([]qualityevent.Event, 0, len(needed))
		filter := []any{coverageDSL{"terms": coverageDSL{"event.dataset": []string{qualityevent.Dataset, qualityevent.SiteSampleDataset}}}}
		_, err = es.scanEventPIT(ctx, tenant, "context", model.SearchRequest{Start: start, End: cutoff}, []string{"quality"}, filter, 0, func(ctx context.Context) error { return ctx.Err() }, func(doc model.Alert) error {
			ref, ok := needed[doc.EventID]
			if !ok {
				return nil
			}
			e, err := ref.decode(doc, tenant)
			if err != nil {
				return err
			}
			readings.Add(e, tenant, end)
			found = append(found, e)
			delete(needed, doc.EventID)
			return nil
		}, true)
		if err != nil {
			return err
		}
		if len(needed) > 0 {
			return analytics.ErrIncomplete
		}
		p.collection.put(tenant, found)
	}
	return nil
}
