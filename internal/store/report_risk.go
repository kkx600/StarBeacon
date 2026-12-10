package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/analytics"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/model"
)

func reportRiskAudience(u model.Principal) string {
	if u.Role == "admin" {
		return "admin"
	}
	if u.AssetScope() == "" && u.HasAccess(model.IncidentAccess) {
		return "investigator"
	}
	return "observer"
}

// 冻结整案、普通观测者和静态组的独立口径。组内评分不能从整租户总分中扣减。
func (p *Postgres) FreezeReportRisks(ctx context.Context, es *Elasticsearch, actor model.Principal, window analytics.Window, key ed25519.PublicKey) ([]analytics.ReportRiskProjection, error) {
	var out []analytics.ReportRiskProjection
	err := p.tenantTx(ctx, actor.TenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := configurationActor(ctx, tx, actor, true, model.ErrUnauthenticated); err != nil {
			return err
		}
		groups, err := tx.Query(ctx, `SELECT g.id,ARRAY(SELECT a.id FROM inventory_objects a WHERE a.tenant_id=$1 AND a.kind='assets'
		 AND a.active AND a.group_id=g.id ORDER BY a.id) FROM inventory_objects g WHERE g.tenant_id=$1 AND g.kind='groups'
		 AND g.active AND NOT(g.data ? 'rule') ORDER BY g.id`, actor.TenantID)
		if err != nil {
			return err
		}
		// 这里只构造计分所需的权限形状。数据库身份在事务开头按真实生成者校验。
		reader := func(group string, permissions ...string) model.Principal {
			return model.Principal{TenantID: actor.TenantID, Role: "viewer", Access: &model.AccessProfile{AssetGroup: group, Permissions: permissions}}
		}
		readers := []model.Principal{actor, reader("", model.IncidentAccess), reader("", model.ObserveAccess)}
		members := map[string][]string{"": {}}
		for groups.Next() {
			var id string
			var ids []string
			if err := groups.Scan(&id, &ids); err != nil {
				groups.Close()
				return err
			}
			readers = append(readers, reader(id, model.ObserveAccess))
			members[id] = ids
		}
		groups.Close()
		if err := groups.Err(); err != nil {
			return err
		}
		q := analytics.RiskQuery{CoverageQuery: analytics.CoverageQuery{Window: window}}
		risks, err := freezeRiskReaders(ctx, tx, es, actor.TenantID, q, readers, key)
		if err != nil {
			return err
		}
		impact, err := freezeReportImpact(ctx, tx, es, actor.TenantID, q, members)
		if err != nil {
			return err
		}
		for i, risk := range risks {
			out = append(out, analytics.ReportRiskProjection{Audience: reportRiskAudience(readers[i]), Members: members[risk.Scope.Group], Risk: risk, Impact: impact[risk.Scope.Group]})
		}
		return nil
	})
	return out, err
}

type frozenReportSummary struct {
	analytics.RiskSnapshot
	Impact         *analytics.ReportAssetImpact     `json:"asset_impact,omitempty"`
	SourceProgress []analytics.ReportSourceProgress `json:"source_progress,omitempty"`
}

func saveReportRisks(ctx context.Context, tx pgx.Tx, tenant, id string, window analytics.Window, projections []analytics.ReportRiskProjection) error {
	if len(projections) < 3 {
		return assistant.ErrInput
	}
	batch := &pgx.Batch{}
	for _, projection := range projections {
		risk := projection.Risk
		if projection.Impact == nil || risk.Scope.Tenant != tenant || !risk.Window.Start.Equal(window.Start) || !risk.Window.End.Equal(window.End) {
			return assistant.ErrInput
		}
		items := risk.Items
		if items == nil {
			items = []analytics.RiskRow{}
		}
		risk.Items = nil
		printable := projection.Impact.Printable()
		// 下载只读取摘要与少量例项，完整资产修订和证据引用随同一报告事务保存。
		summary, err := json.Marshal(struct {
			frozenReportSummary
			Receipts analytics.ImpactDetails `json:"asset_impact_receipts"`
		}{frozenReportSummary{RiskSnapshot: risk, Impact: &printable, SourceProgress: projection.SourceProgress}, projection.Impact.ImpactDetails})
		if err != nil {
			return err
		}
		receipts, err := json.Marshal(items)
		if err != nil {
			return err
		}
		batch.Queue(`INSERT INTO report_risk_snapshots(tenant_id,report_id,audience,group_id,member_ids,summary,receipts)
		 VALUES($1,$2,$3,$4,$5,$6,$7)`, tenant, id, projection.Audience, risk.Scope.Group, projection.Members, summary, receipts)
	}
	return tx.SendBatch(ctx, batch).Close()
}

// 只读取本次下载可以使用的一个冻结版本。新加入组内的资产不改变旧报表，失去原授权时保留正文。
func loadReportRisk(ctx context.Context, tx pgx.Tx, u model.Principal, id string) (*frozenReportSummary, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT (s.summary - 'asset_impact_receipts') || jsonb_build_object('items',COALESCE((
	 SELECT jsonb_agg(top.item ORDER BY top.ord) FROM (SELECT item,ord FROM jsonb_array_elements(s.receipts) WITH ORDINALITY AS r(item,ord)
	  WHERE (item->>'upper')::int>=80 ORDER BY ord LIMIT $5) top),'[]'::jsonb))
	 FROM report_risk_snapshots s WHERE s.tenant_id=$1 AND s.report_id=$2 AND s.audience=$3 AND s.group_id=$4
	 AND ($4='' OR (EXISTS(SELECT 1 FROM inventory_objects g WHERE g.tenant_id=$1 AND g.kind='groups' AND g.id=$4
	 AND g.active AND NOT(g.data ? 'rule')) AND s.member_ids <@ ARRAY(SELECT a.id FROM inventory_objects a
	 WHERE a.tenant_id=$1 AND a.kind='assets' AND a.active AND a.group_id=$4)))`, u.TenantID, id, reportRiskAudience(u), u.AssetScope(), analytics.ReportRiskLimit).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var risk frozenReportSummary
	if err := json.Unmarshal(raw, &risk); err != nil {
		return nil, err
	}
	return &risk, nil
}
