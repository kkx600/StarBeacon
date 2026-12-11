package store

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/governance"
	"github.com/kkx600/StarBeacon/internal/model"
)

type GroupRiskSource struct {
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	GrantID  string `json:"-"`
}

// 集团只收到两项计数、统计时点和完整性标记。事件和逐项评分留在出数租户。
type GroupRiskCounts struct {
	AsOf              time.Time `json:"as_of"`
	High              int       `json:"high,string"`
	Uncertain         int       `json:"uncertain,string"`
	HistoryIncomplete bool      `json:"history_incomplete"`
	CountsComplete    bool      `json:"counts_complete"`
}

const activeGroupRiskGrants = ` FROM group_risk_grants g
 JOIN tenants s ON s.id=g.tenant_id AND s.active JOIN tenants r ON r.id=g.recipient_id AND r.active
 WHERE g.recipient_id=$1 AND g.effective_from<=$2 AND g.revoked_at IS NULL AND g.expires_at>statement_timestamp()`

func (p *Postgres) groupRiskSources(ctx context.Context, actor model.Principal, end time.Time, source string) (rows []GroupRiskSource, err error) {
	if actor.AssetScope() != "" || !actor.HasAccess(model.ObserveAccess) {
		return nil, governance.ErrDenied
	}
	err = p.TenantTx(ctx, actor.TenantID, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, false, governance.ErrDenied); err != nil {
			return err
		}
		found, err := tx.Query(ctx, `SELECT g.tenant_id,s.name,g.grant_id`+activeGroupRiskGrants+` AND ($3::text='' OR g.tenant_id=$3) ORDER BY g.tenant_id`, actor.TenantID, end, source)
		if err != nil {
			return err
		}
		rows, err = pgx.CollectRows(found, pgx.RowToStructByPos[GroupRiskSource])
		return err
	})
	return
}

func (p *Postgres) GroupRiskSources(ctx context.Context, actor model.Principal, end time.Time) ([]GroupRiskSource, error) {
	return p.groupRiskSources(ctx, actor, end, "")
}

func (p *Postgres) groupRiskGrant(ctx context.Context, actor model.Principal, end time.Time, source string) (string, error) {
	rows, err := p.groupRiskSources(ctx, actor, end, source)
	if err != nil {
		return "", err
	}
	if len(rows) != 1 {
		return "", governance.ErrMissing
	}
	return rows[0].GrantID, nil
}

func (p *Postgres) GroupRiskAt(ctx context.Context, es *Elasticsearch, actor model.Principal, source string, end time.Time, key ed25519.PublicKey) (GroupRiskCounts, error) {
	var out GroupRiskCounts
	if !contract.ValidID(source) {
		return out, governance.ErrInput
	}
	grant, err := p.groupRiskGrant(ctx, actor, end, source)
	if err != nil {
		return out, err
	}

	// 在子公司的行级隔离事务内，沿用普通观测者的评分。集团账号的管理员身份不参与计分。
	err = p.tenantTx(ctx, source, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var authorized bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1`+activeGroupRiskGrants+` AND g.tenant_id=$3 AND g.grant_id=$4)`, actor.TenantID, end, source, grant).Scan(&authorized); err != nil {
			return err
		}
		if !authorized {
			return governance.ErrMissing
		}
		reader := model.Principal{TenantID: source, Role: "viewer", Access: &model.AccessProfile{Permissions: []string{model.ObserveAccess}}}
		q := analytics.RiskQuery{CoverageQuery: analytics.CoverageQuery{Window: analytics.Window{Start: end.Add(-24 * time.Hour), End: end}}}
		risks, err := freezeRiskReaders(ctx, tx, es, source, q, []model.Principal{reader}, key)
		if err != nil {
			return err
		}
		out = GroupRiskCounts{AsOf: end, High: risks[0].High, Uncertain: risks[0].Uncertain, HistoryIncomplete: risks[0].HistoryIncomplete, CountsComplete: risks[0].CountsComplete()}
		return nil
	})
	if err != nil {
		return GroupRiskCounts{}, err
	}
	// 独立事务取得评分结束后的授权状态，防止耗时核算期间撤销或重签后仍发出旧结果。
	current, err := p.groupRiskGrant(ctx, actor, end, source)
	if err != nil {
		return GroupRiskCounts{}, err
	}
	if current != grant {
		return GroupRiskCounts{}, governance.ErrMissing
	}
	return out, nil
}
