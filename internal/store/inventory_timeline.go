package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/inventory"
	"github.com/kkx600/StarBeacon/internal/model"
	responseapi "github.com/kkx600/StarBeacon/internal/response"
)

// 当前修订来自登记对象；历史只使用仍保留且覆盖查询时刻的已结束修订。
// 修订日志只追加。若中间修订已过期，不推定更早修订一直有效到当前。
const inventoryRevisionEnd = `CASE WHEN c.revision=h.revision+1 THEN c.updated_at ELSE n.valid_from END`
const inventoryHistoryNeighbors = ` FROM inventory_history h
	JOIN inventory_objects c ON c.tenant_id=h.tenant_id AND c.kind=h.kind AND c.id=h.id
	LEFT JOIN inventory_history n ON n.tenant_id=h.tenant_id AND n.kind=h.kind AND n.id=h.id AND n.revision=h.revision+1`

const inventoryAt = `
	SELECT id,kind,revision,data,active,created_at,updated_at,NULL::timestamptz AS valid_until
	FROM inventory_objects WHERE tenant_id=$1 AND kind=$2 AND ($3::timestamptz IS NULL OR updated_at<=$3)
	UNION ALL
	SELECT h.id,h.kind,h.revision,h.data,h.active,h.valid_from,h.valid_from,` + inventoryRevisionEnd + inventoryHistoryNeighbors + `
	WHERE h.tenant_id=$1 AND h.kind=$2 AND h.valid_from<=$3 AND ` + inventoryRevisionEnd + `>$3 AND h.expires_at>now()`

const matchMembership = ` FROM (` + inventoryAt + `) o WHERE o.active AND id>$4
	AND ($5='' OR data->>'group_id'=$5)
	AND ($6='' OR data->>'organization_id'=$6)
	AND ($7='' OR data->>'business_id'=$7)
	AND ($8='' OR data->>'network_domain'=$8)
	AND (jsonb_array_length($9::jsonb)=0 OR data->'tags' @> $9::jsonb)
	AND ($10='' OR EXISTS(SELECT 1 FROM jsonb_array_elements(data->'interfaces') i,
		LATERAL jsonb_array_elements_text(i->'ips') p(ip) WHERE p.ip::inet <<= NULLIF($10,'')::inet))`

func (p *Postgres) InventoryMembership(ctx context.Context, u model.Principal, q inventory.MembershipQuery) (inventory.Page, error) {
	page := inventory.Page{Items: []inventory.Record{}}
	if !q.Valid() {
		return page, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, false, responseapi.ErrPermission); err != nil {
			return err
		}
		rule := inventory.GroupRule{}
		groupID := q.GroupID
		if groupID != "" {
			var raw []byte
			if err := tx.QueryRow(ctx, `SELECT data FROM (`+inventoryAt+`) g WHERE id=$4`, u.TenantID, "groups", q.At, groupID).Scan(&raw); err != nil {
				return err
			}
			var group inventory.Group
			if err := json.Unmarshal(raw, &group); err != nil {
				return err
			}
			if !group.Active {
				return nil
			}
			if group.Rule != nil {
				groupID, rule = "", *group.Rule
				if err := rule.Normalize(); err != nil {
					return err
				}
			}
		}
		if q.OrganizationID != "" && rule.OrganizationID != "" && q.OrganizationID != rule.OrganizationID ||
			q.BusinessID != "" && rule.BusinessID != "" && q.BusinessID != rule.BusinessID {
			return nil
		}
		if q.OrganizationID != "" {
			rule.OrganizationID = q.OrganizationID
		}
		if q.BusinessID != "" {
			rule.BusinessID = q.BusinessID
		}
		args := append(membershipArgs(u.TenantID, q.At, q.Cursor, groupID, rule), q.Limit+1)
		rows, err := tx.Query(ctx, `SELECT id,kind,revision,data,created_at,updated_at,valid_until`+matchMembership+` ORDER BY id LIMIT $11`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var record inventory.Record
			if err := rows.Scan(&record.ID, &record.Kind, &record.Revision, &record.Data, &record.CreatedAt, &record.UpdatedAt, &record.ValidUntil); err != nil {
				return err
			}
			page.Items = append(page.Items, record)
		}
		return rows.Err()
	})
	if len(page.Items) > q.Limit {
		page.Items = page.Items[:q.Limit]
		page.NextCursor = page.Items[q.Limit-1].ID
	}
	return page, err
}

func membershipArgs(tenant string, at *time.Time, cursor, group string, rule inventory.GroupRule) []any {
	tags := rule.Tags
	if tags == nil {
		tags = []string{}
	}
	raw, _ := json.Marshal(tags)
	return []any{tenant, "assets", at, cursor, group, rule.OrganizationID, rule.BusinessID, rule.NetworkDomain, raw, rule.Prefix}
}

const GroupPreviewLimit = 10000

func (p *Postgres) PreviewInventoryGroup(ctx context.Context, u model.Principal, rule inventory.GroupRule) (int, error) {
	if err := rule.Normalize(); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, true, responseapi.ErrPermission); err != nil {
			return err
		}
		if err := inventoryBelongsTo(ctx, tx, u.TenantID, rule.OrganizationID, rule.BusinessID, true); err != nil {
			return err
		}
		args := append(membershipArgs(u.TenantID, nil, "", "", rule), GroupPreviewLimit+1)
		return tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT id`+matchMembership+` LIMIT $11) c`, args...).Scan(&count)
	})
	return count, err
}

type AssetConflictPage struct {
	Items     []inventory.AddressConflict `json:"items"`
	Truncated bool                        `json:"truncated"`
	Start     time.Time                   `json:"start"`
	End       time.Time                   `json:"end"`
}

func (p *Postgres) AssetConflicts(ctx context.Context, u model.Principal, id string, start, end time.Time) (AssetConflictPage, error) {
	result := AssetConflictPage{Items: []inventory.AddressConflict{}, Start: start, End: end}
	if !contract.ValidID(id) || start.Year() < 2000 || !end.After(start) || end.Sub(start) > 31*24*time.Hour || end.After(time.Now()) {
		return result, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, u, false, responseapi.ErrPermission); err != nil {
			return err
		}
		var found string
		if err := tx.QueryRow(ctx, `SELECT id FROM inventory_objects WHERE tenant_id=$1 AND kind='assets' AND id=$2`, u.TenantID, id).Scan(&found); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH versions AS (
			SELECT h.id,h.name,h.revision,h.data,h.valid_from,`+inventoryRevisionEnd+` AS valid_until`+inventoryHistoryNeighbors+`
			WHERE h.tenant_id=$1 AND h.kind='assets' AND h.active AND h.expires_at>now() AND h.valid_from<$4 AND `+inventoryRevisionEnd+`>$3
			UNION ALL SELECT id,name,revision,data,updated_at,$4 FROM inventory_objects
			WHERE tenant_id=$1 AND kind='assets' AND active AND updated_at<$4
		), addresses AS (
			SELECT DISTINCT v.id,v.name,v.revision,v.data->>'network_domain' AS domain,p.ip,v.valid_from,v.valid_until
			FROM versions v CROSS JOIN LATERAL jsonb_array_elements(v.data->'interfaces') i
			CROSS JOIN LATERAL jsonb_array_elements_text(i->'ips') p(ip)
		)
		SELECT a.ip,a.domain,b.id,b.name,a.revision,b.revision,
			greatest(a.valid_from,b.valid_from,$3),least(a.valid_until,b.valid_until,$4)
		FROM addresses a JOIN addresses b ON a.domain=b.domain AND a.ip=b.ip AND a.id<>b.id
		WHERE a.id=$2 AND greatest(a.valid_from,b.valid_from,$3)<least(a.valid_until,b.valid_until,$4)
		ORDER BY greatest(a.valid_from,b.valid_from,$3) DESC,a.ip,b.id,a.revision,b.revision LIMIT 101`, u.TenantID, id, start, end)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item inventory.AddressConflict
			if err := rows.Scan(&item.Address, &item.NetworkDomain, &item.PeerID, &item.PeerName, &item.AssetRevision, &item.PeerRevision, &item.Since, &item.Until); err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if len(result.Items) > 100 {
		result.Items, result.Truncated = result.Items[:100], true
	}
	return result, err
}
