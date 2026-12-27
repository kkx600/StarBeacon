package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// AddressOwner 是登记资产或网段中与地址对应的对象。同一地址在不同网络域可能属于不同资产。
type AddressOwner struct {
	Address string `json:"-"`
	Kind    string `json:"kind"` // assets 或 networks
	ID      string `json:"id"`
	Name    string `json:"name"`
}

// AddressOwners 查找地址对应的在用资产，没有资产时返回范围最小的在用网段。group 非空时只返回该资产组。
func (p *Postgres) AddressOwners(ctx context.Context, tenant, group string, addresses []string) (map[string]AddressOwner, error) {
	out := map[string]AddressOwner{}
	if len(addresses) == 0 {
		return out, nil
	}
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH wanted AS (SELECT DISTINCT unnest($3::text[]) AS address), objects AS MATERIALIZED (
		  SELECT id,kind,name,data FROM inventory_objects WHERE tenant_id=$1 AND active AND kind IN ('assets','networks') AND ($2='' OR group_id=$2))
		 SELECT DISTINCT ON(address) address,kind,id,name FROM (
		  SELECT w.address,o.kind,o.id,o.name,129 AS bits FROM objects o
		   CROSS JOIN LATERAL jsonb_array_elements(o.data->'interfaces') i CROSS JOIN LATERAL jsonb_array_elements_text(i->'ips') ip(address)
		   JOIN wanted w ON w.address=ip.address WHERE o.kind='assets'
		  UNION ALL
		  SELECT w.address,o.kind,o.id,o.name,masklen((o.data->>'prefix')::inet) FROM objects o JOIN wanted w ON w.address::inet<<=(o.data->>'prefix')::inet WHERE o.kind='networks'
		 ) found ORDER BY address,bits DESC,id`, tenant, group, addresses)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v AddressOwner
			if err := rows.Scan(&v.Address, &v.Kind, &v.ID, &v.Name); err != nil {
				return err
			}
			out[v.Address] = v
		}
		return rows.Err()
	})
	return out, err
}
