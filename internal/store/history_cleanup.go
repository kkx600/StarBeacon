package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// 清理谓词只引用已固化的到期时间。活动配置、未决副作用和被引用版本均独立保护。
type historyCategory struct {
	table, expiry, predicate string
}

// 分类下标是数据库中的续点，新增分类只追加到末尾。
var historyCategories = []historyCategory{
	{"operation_audits", "expires_at", "true"},
	{"login_audits", "expires_at", "true"},
	{"sensor_tasks", "retain_until", `(state IN ('succeeded','failed','expired','cancelled') OR (state='unknown' AND (kind<>'rules.apply' OR rule_resolution IS NOT NULL)) OR (state='queued' AND delivery_count=0 AND expires_at<=now())) AND (kind<>'applications.apply' OR state NOT IN ('succeeded','unknown') OR EXISTS(SELECT 1 FROM sensor_tasks n WHERE n.tenant_id=h.tenant_id AND n.sensor_id=h.sensor_id AND n.registration_id=h.registration_id AND n.kind='applications.apply' AND n.state='succeeded' AND n.created_at>h.created_at)) AND NOT EXISTS(SELECT 1 FROM rule_sync_runs r WHERE r.tenant_id=h.tenant_id AND r.tasks ? h.id AND (r.finished_at IS NULL OR r.expires_at>now())) AND NOT EXISTS(SELECT 1 FROM response_watchlist_checks c WHERE c.tenant_id=h.tenant_id AND c.task_id=h.id)`},
	{"inventory_history", "expires_at", "true"},
	{"retention_previews", "expires_at", "true"},
	{"retention_changes", "expires_at", "true"},
	{"notification_deliveries", "expires_at", `state<>'running' AND (lease_until IS NULL OR lease_until<=now())`},
	{"notification_batches", "expires_at", `NOT EXISTS(SELECT 1 FROM notification_deliveries d WHERE d.tenant_id=h.tenant_id AND d.batch_id=h.id)`},
	{"notification_channel_versions", "expires_at", `NOT EXISTS(SELECT 1 FROM notification_channels c WHERE c.tenant_id=h.tenant_id AND c.id=h.channel_id AND c.revision=h.revision) AND NOT EXISTS(SELECT 1 FROM notification_batches b WHERE b.tenant_id=h.tenant_id AND b.channel_id=h.channel_id AND b.channel_revision=h.revision)`},
	{"model_capability_checks", "expires_at", `state<>'running'`},
	{"model_provider_versions", "expires_at", `NOT EXISTS(SELECT 1 FROM model_providers p WHERE p.tenant_id=h.tenant_id AND p.id=h.provider_id AND p.revision=h.revision) AND NOT EXISTS(SELECT 1 FROM model_capability_checks c WHERE c.tenant_id=h.tenant_id AND c.provider_id=h.provider_id AND c.provider_revision=h.revision) AND NOT EXISTS(SELECT 1 FROM analysis_jobs j WHERE j.tenant_id=h.tenant_id AND j.provider_id=h.provider_id AND j.provider_revision=h.revision) AND NOT EXISTS(SELECT 1 FROM rule_generation_jobs g WHERE g.tenant_id=h.tenant_id AND g.provider_id=h.provider_id AND g.provider_revision=h.revision) AND NOT EXISTS(SELECT 1 FROM alert_triage_jobs t WHERE t.tenant_id=h.tenant_id AND t.provider_id=h.provider_id AND t.provider_revision=h.revision) AND NOT EXISTS(SELECT 1 FROM response_plugin_generations g WHERE g.tenant_id=h.tenant_id AND g.provider_id=h.provider_id AND g.provider_revision=h.revision) AND NOT EXISTS(SELECT 1 FROM report_plans p WHERE p.tenant_id=h.tenant_id AND p.provider_id=h.provider_id AND p.provider_revision=h.revision) AND NOT EXISTS(SELECT 1 FROM report_plan_runs r WHERE r.tenant_id=h.tenant_id AND r.provider_id=h.provider_id AND r.provider_revision=h.revision)`},
	{"report_plan_runs", "expires_at", `(state<>'preparing' OR deadline<=now()) AND NOT EXISTS(SELECT 1 FROM starbeacon_jobs.river_job j WHERE j.id=h.river_job_id AND j.state NOT IN ('completed','cancelled','discarded'))`},
	{"analysis_jobs", "expires_at", `state NOT IN ('queued','running') AND NOT EXISTS(SELECT 1 FROM starbeacon_jobs.river_job j WHERE j.id=h.river_job_id AND j.state NOT IN ('completed','cancelled','discarded')) AND NOT EXISTS(SELECT 1 FROM report_plan_runs r WHERE r.tenant_id=h.tenant_id AND r.analysis_id=h.id)`},
	{"analysis_threads", "expires_at", `NOT EXISTS(SELECT 1 FROM analysis_jobs j WHERE j.tenant_id=h.tenant_id AND j.thread_id=h.id)`},
	{"sessions", "expires_at", `user_id IN(SELECT id FROM users WHERE tenant_id=$1)`},
	{"routes", "expires_at", "true"},
	// 先清历史，再清无引用的当前记录。
	{"alert_assessment_changes", "expires_at", "true"},
	{"alert_assessments", "expires_at", `NOT EXISTS(SELECT 1 FROM alert_assessment_changes c WHERE c.tenant_id=h.tenant_id AND c.event_id=h.event_id)`},
	{"rule_generation_jobs", "expires_at", `state NOT IN ('queued','running') AND NOT EXISTS(SELECT 1 FROM starbeacon_jobs.river_job j WHERE j.id=h.river_job_id AND j.state NOT IN ('completed','cancelled','discarded')) AND NOT EXISTS(SELECT 1 FROM rule_packages p WHERE p.tenant_id=h.tenant_id AND p.generation_id=h.id)`},
	{"alert_triage_jobs", "expires_at", `state NOT IN ('queued','running') AND NOT EXISTS(SELECT 1 FROM starbeacon_jobs.river_job j WHERE j.id=h.river_job_id AND j.state NOT IN ('completed','cancelled','discarded'))`},
	{"incident_changes", "expires_at", `NOT EXISTS(SELECT 1 FROM incidents i WHERE i.tenant_id=h.tenant_id AND i.id=h.incident_id AND i.state<>'closed')`},
	{"incidents", "expires_at", `state='closed' AND NOT EXISTS(SELECT 1 FROM incident_changes c WHERE c.tenant_id=h.tenant_id AND c.incident_id=h.id) AND NOT EXISTS(SELECT 1 FROM incident_tasks t WHERE t.tenant_id=h.tenant_id AND t.incident_id=h.id) AND NOT EXISTS(SELECT 1 FROM incident_notes n WHERE n.tenant_id=h.tenant_id AND n.incident_id=h.id)`},
	{"user_management_requests", "expires_at", "true"},
	{"sensor_management_requests", "expires_at", "true"},
	{"saved_search_changes", "expires_at", "true"},
	{"saved_searches", "expires_at", `NOT active AND NOT EXISTS(SELECT 1 FROM saved_search_changes c WHERE c.tenant_id=h.tenant_id AND c.query_id=h.id AND c.generation_id=h.generation_id)`},
	{"application_rule_revisions", "expires_at", `NOT EXISTS(SELECT 1 FROM application_rules c WHERE c.tenant_id=h.tenant_id AND c.id=h.rule_id AND c.revision=h.revision)`},
	{"decision_policy_revisions", "expires_at", `NOT EXISTS(SELECT 1 FROM decision_policies c WHERE c.tenant_id=h.tenant_id AND c.id=h.policy_id AND c.revision=h.revision)`},
	{"decision_evaluations", "expires_at", "true"},
	{"decision_responses", "expires_at", "true"},
	{"decision_continuous_runs", "expires_at", "true"},
	{"decision_triage_triggers", "expires_at", `state<>'pending'`},
	{"rule_sync_runs", "expires_at", `finished_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM rule_rollout_targets t JOIN rule_rollouts r ON r.tenant_id=t.tenant_id AND r.id=t.rollout_id WHERE t.tenant_id=h.tenant_id AND t.plan_id=h.plan_id AND t.execution_revision=h.plan_revision AND (r.finished_at IS NULL OR r.expires_at>now()))`},
	{"probe_enrollments", "retain_until", `true`},
	{"probe_certificates", "retain_until", `state<>'signing' AND (not_after IS NULL OR not_after<=now())`},
	{"incident_task_changes", "expires_at", `EXISTS(SELECT 1 FROM incidents i WHERE i.tenant_id=h.tenant_id AND i.id=h.incident_id AND i.state='closed')`},
	{"incident_tasks", "expires_at", `state IN('completed','cancelled') AND EXISTS(SELECT 1 FROM incidents i WHERE i.tenant_id=h.tenant_id AND i.id=h.incident_id AND i.state='closed') AND NOT EXISTS(SELECT 1 FROM incident_task_changes c WHERE c.tenant_id=h.tenant_id AND c.task_id=h.id)`},
	{"sensor_quality_outbox", "expires_at", `state IN('done','expired','pending') OR (state='leased' AND lease_until<=now())`},
	{"sensor_quality_cursors", "expires_at", `NOT EXISTS(SELECT 1 FROM sensors s WHERE s.tenant_id=h.tenant_id AND s.id=h.sensor_id AND s.registration_id=h.registration_id)`},
	{"rule_rollouts", "expires_at", `finished_at IS NOT NULL`},
	{"correlation_rule_revisions", "expires_at", `NOT EXISTS(SELECT 1 FROM correlation_rules c WHERE c.tenant_id=h.tenant_id AND c.id=h.rule_id AND c.revision=h.revision)`},
	{"watchlist_revisions", "expires_at", `NOT EXISTS(SELECT 1 FROM watchlists w WHERE w.tenant_id=h.tenant_id AND w.id=h.list_id AND w.revision=h.revision) AND NOT EXISTS(SELECT 1 FROM watchlist_hits x WHERE x.tenant_id=h.tenant_id AND x.list_id=h.list_id AND x.list_revision=h.revision)`},
	{"incident_note_changes", "expires_at", `EXISTS(SELECT 1 FROM incidents i WHERE i.tenant_id=h.tenant_id AND i.id=h.incident_id AND i.state='closed')`},
	{"incident_notes", "expires_at", `EXISTS(SELECT 1 FROM incidents i WHERE i.tenant_id=h.tenant_id AND i.id=h.incident_id AND i.state='closed') AND NOT EXISTS(SELECT 1 FROM incident_note_changes c WHERE c.tenant_id=h.tenant_id AND c.note_id=h.id)`},
	{"response_watchlist_checks", "expires_at", `EXISTS(SELECT 1 FROM sensor_tasks t WHERE t.tenant_id=h.tenant_id AND t.id=h.task_id AND t.retain_until<=now() AND (t.state IN('succeeded','failed','expired','cancelled','unknown') OR (t.state='queued' AND t.delivery_count=0 AND t.expires_at<=now())))`},
	{"watchlist_hits", "expires_at", "true"},
	{"watchlist_hit_days", "expires_at", "true"},
	{"packet_session_outbox", "expires_at", "true"},
	{"response_plugin_generations", "expires_at", `state NOT IN ('queued','running') AND NOT EXISTS(SELECT 1 FROM starbeacon_jobs.river_job j WHERE j.id=h.river_job_id AND j.state NOT IN ('completed','cancelled','discarded'))`},
	{"gateway_block_requests", "expires_at", "true"},
	{"decision_plan_reviews", "expires_at", "true"},
	{"playbook_runs", "expires_at", "true"},
	{"response_emergencies", "expires_at", "resumed_at IS NOT NULL"},
	{"response_notification_outbox", "expires_at", "true"},
	{"intelligence_syncs", "expires_at", "true"},
	{"intelligence_hits", "expires_at", "true"},
	{"intelligence_history_jobs", "expires_at", `NOT EXISTS(SELECT 1 FROM intelligence_hits m WHERE m.tenant_id=h.tenant_id AND m.origin_id=h.id) AND NOT EXISTS(SELECT 1 FROM starbeacon_jobs.river_job j WHERE j.id=h.river_job_id AND j.state NOT IN ('completed','cancelled','discarded'))`},
	{"intelligence_gaps", "expires_at", "true"},
	{"ingest_source_receipts", "expires_at", "true"},
	{"ingest_source_quality", "expires_at", "true"},
	{"ingest_source_positions", "expires_at", "true"},
	{"protocol_qualifications", "expires_at", "true"},
	{"rule_releases", "expires_at", `superseded_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM rule_sync_plans p JOIN rule_sync_runs r ON r.tenant_id=p.tenant_id AND r.plan_id=p.id WHERE p.tenant_id=h.tenant_id AND p.release_id=h.id)`},
	{"alert_source_periods", "expires_at", "true"},
	{"sensor_metrics", "expires_at", "true"},
	{"tls_key_batches", "expires_at", "true"},
	{"analysis_attachments", "expires_at", "true"},
	{"raw_archive_hours", "expires_at", "true"},
	{"raw_archive_resends", "expires_at", "state IN('completed','cancelled')"},
	{"upgrade_rollouts", "expires_at", "finished_at IS NOT NULL"},
	{"response_requests", "expires_at", "true"},
	{"mcp_tasks", "expires_at", "true"},
}

const historyTableLimit = 256

type HistorySweep struct {
	Tenants int
	Deleted int64
	ByTable map[string]int64
}

// receiptBatch 是回执单次删除的行数。实测 1,400 万行的表上每批用时 0.2 至 0.7 秒。
const receiptBatch = 8192

// DrainHistory 在限定时间内连续执行小批清理，直到没有积压。每轮是独立的短事务，不长时间占用行锁。
// 回执每批事件一行，每分钟可达数万行，先用一半时间单独清理。
func (p *Postgres) DrainHistory(ctx context.Context, budget time.Duration) (HistorySweep, error) {
	total := HistorySweep{ByTable: map[string]int64{}}
	deadline := time.Now().Add(budget)
	receipts, failed := p.drainReceipts(ctx, time.Now().Add(budget/2))
	total.Deleted, total.ByTable["ingest_source_receipts"] = receipts, receipts
	for {
		report, err := p.SweepHistory(ctx)
		total.Tenants += report.Tenants
		total.Deleted += report.Deleted
		backlog := false
		for table, count := range report.ByTable {
			total.ByTable[table] += count
			backlog = backlog || count >= historyTableLimit
		}
		if err != nil || !backlog || !time.Now().Before(deadline) {
			return total, errors.Join(failed, err)
		}
	}
}

// drainReceipts 大批删除到期回执。回执没有引用需要核对，多个实例同时清理时各取未锁定的行。
func (p *Postgres) drainReceipts(ctx context.Context, deadline time.Time) (int64, error) {
	rows, err := p.Pool.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return 0, err
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	var total int64
	var failed error
	for _, tenant := range tenants {
		for deleted := int64(receiptBatch); deleted == receiptBatch && ctx.Err() == nil && time.Now().Before(deadline); {
			err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='10s'; SET LOCAL synchronous_commit=off`); err != nil {
					return err
				}
				tag, err := tx.Exec(ctx, `WITH picked AS MATERIALIZED(SELECT ctid FROM ingest_source_receipts WHERE tenant_id=$1 AND expires_at<=now() ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)
					DELETE FROM ingest_source_receipts WHERE ctid=ANY(ARRAY(SELECT ctid FROM picked))`, tenant, receiptBatch)
				deleted = tag.RowsAffected()
				return err
			})
			if err != nil {
				failed = errors.Join(failed, fmt.Errorf("清理批次回执: %w", err))
				break
			}
			total += deleted
		}
	}
	return total, failed
}

// 每轮最多访问 32 个租户、删除 4096 条记录；单租户最多 1024 条、单表最多 256 条。
// 分类游标和删除同事务持久化；租户行锁使多实例跳过正在处理的租户。
func (p *Postgres) SweepHistory(parent context.Context) (HistorySweep, error) {
	report := HistorySweep{ByTable: map[string]int64{}}
	if err := parent.Err(); err != nil {
		return report, err
	}
	if !p.historySweepMu.TryLock() {
		return report, errors.New("历史清理已在运行")
	}
	defer p.historySweepMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	// 匿名登录审计不能借用其他租户的作用域，也不能无限占用剩余清理预算。
	anonymous, err := p.sweepAnonymousLogins(ctx)
	report.Deleted, report.ByTable["login_audits"] = anonymous, anonymous
	// 一个作用域失败不阻止其他租户；返回部分提交结果与失败，不能宣称全部清理完成。
	rows, queryErr := p.Pool.Query(ctx, `SELECT id FROM tenants WHERE id>$1 ORDER BY id LIMIT 32`, p.historySweepAfter)
	if queryErr != nil {
		return report, errors.Join(err, queryErr)
	}
	tenants, queryErr := pgx.CollectRows(rows, pgx.RowTo[string])
	if queryErr != nil {
		return report, errors.Join(err, queryErr)
	}
	if len(tenants) == 0 {
		p.historySweepAfter = ""
		rows, queryErr = p.Pool.Query(ctx, `SELECT id FROM tenants ORDER BY id LIMIT 32`)
		if queryErr != nil {
			return report, errors.Join(err, queryErr)
		}
		tenants, queryErr = pgx.CollectRows(rows, pgx.RowTo[string])
		if queryErr != nil {
			return report, errors.Join(err, queryErr)
		}
	}
	for _, tenant := range tenants {
		if report.Deleted >= 4096 || ctx.Err() != nil {
			break
		}
		counts, sweepErr := p.sweepTenantHistory(ctx, tenant, int(4096-report.Deleted))
		p.historySweepAfter = tenant
		report.Tenants++
		err = errors.Join(err, sweepErr)
		for table, count := range counts {
			report.ByTable[table] += count
			report.Deleted += count
		}
	}
	return report, errors.Join(err, ctx.Err())
}

func historyTimeouts(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='2s'`)
	return err
}

func (p *Postgres) sweepAnonymousLogins(ctx context.Context) (int64, error) {
	tx, err := p.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('starbeacon.tenant_id','',true)`); err != nil {
		return 0, err
	}
	if err = historyTimeouts(ctx, tx); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `WITH picked AS(SELECT ctid FROM login_audits WHERE tenant_id IS NULL AND expires_at<=now() ORDER BY expires_at,id LIMIT 256) DELETE FROM login_audits h USING picked WHERE h.ctid=picked.ctid`)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// sweepTenantHistory 清理一个租户。某一分类因锁或超时失败时整轮回滚，再排除该分类重做一次，
// 使其余分类照常提交；失败原因仍然返回，下一轮会重新尝试该分类。
func (p *Postgres) sweepTenantHistory(ctx context.Context, tenant string, budget int) (map[string]int64, error) {
	counts, stuck, err := p.sweepCategories(ctx, tenant, budget, -1)
	if err != nil && stuck >= 0 {
		var again error
		counts, _, again = p.sweepCategories(ctx, tenant, budget, stuck)
		err = errors.Join(err, again)
	}
	return counts, err
}

// sweepCategories 从续点开始清理各分类。skip 不小于 0 时从其后一类开始，不处理该分类；失败时返回出错的分类。
func (p *Postgres) sweepCategories(ctx context.Context, tenant string, budget, skip int) (map[string]int64, int, error) {
	counts, stuck, total := map[string]int64{}, -1, len(historyCategories)
	err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if err := historyTimeouts(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO retention_maintenance(tenant_id) VALUES($1) ON CONFLICT DO NOTHING`, tenant); err != nil {
			return err
		}
		var next int
		if err := tx.QueryRow(ctx, `SELECT next_category FROM retention_maintenance WHERE tenant_id=$1 FOR UPDATE SKIP LOCKED`, tenant).Scan(&next); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		// CA 调用期限为 15 秒；进程崩溃遗留的签发不重试，转为未知状态保留核查依据。
		if _, err := tx.Exec(ctx, `WITH picked AS(SELECT id FROM probe_certificates WHERE tenant_id=$1 AND state='signing' AND created_at<now()-interval '1 minute' ORDER BY created_at,id LIMIT 16 FOR UPDATE SKIP LOCKED) UPDATE probe_certificates p SET state='unknown' FROM picked WHERE p.tenant_id=$1 AND p.id=picked.id`, tenant); err != nil {
			return err
		}
		if err := recoverPluginGenerations(ctx, tx, tenant); err != nil {
			return err
		}
		if next < 0 || next >= len(historyCategories) {
			return errors.New("历史清理分类续点无效")
		}
		if skip >= 0 {
			next, total = (skip+1)%len(historyCategories), total-1
		}
		var deleted int64
		last := ""
		for visited := 0; visited < total; {
			remaining := min(budget-int(deleted), 1024-int(deleted))
			if remaining <= 0 {
				break
			}
			// 批内按每表的最大删除量预留预算，不能用尚未返回的删除数预支额度。
			// 同一事务顺序执行，减少空分类的数据库往返，不改变引用检查和分类续点。
			limit := min(historyTableLimit, remaining)
			size := min(remaining/limit, total-visited)
			batch := &pgx.Batch{}
			for offset := range size {
				category := historyCategories[(next+offset)%len(historyCategories)]
				scope := "h.tenant_id=$1"
				if category.table == "sessions" {
					scope = "true"
				}
				// 标识符和条件均为内部常量；租户与上限始终绑定，不授予历史 UPDATE。
				// 固定有界候选并以独立数组读取，避免 RLS 下的连接计划逐行重算整个候选集。
				// 删除仍重新执行目标表的 RLS、到期与引用保护，不扩大单表预算。
				query := fmt.Sprintf(`WITH picked AS MATERIALIZED(SELECT h.ctid FROM %s h WHERE %s AND h.%s<=now() AND (%s) ORDER BY h.%s,h.ctid LIMIT $2) DELETE FROM %s h WHERE h.ctid=ANY(ARRAY(SELECT ctid FROM picked))`, category.table, scope, category.expiry, category.predicate, category.expiry, category.table)
				batch.Queue(query, tenant, limit)
			}
			results := tx.SendBatch(ctx, batch)
			for range size {
				tag, err := results.Exec()
				if err != nil {
					stuck = next
					return fmt.Errorf("清理历史分类 %s: %w", historyCategories[next].table, errors.Join(err, results.Close()))
				}
				category := historyCategories[next]
				counts[category.table] += tag.RowsAffected()
				deleted += tag.RowsAffected()
				last, next = category.table, (next+1)%len(historyCategories)
				visited++
			}
			if err := results.Close(); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE retention_maintenance SET next_category=$2,last_category=$3,last_deleted=$4::bigint::integer,total_deleted=total_deleted+$4::bigint,checked_at=clock_timestamp() WHERE tenant_id=$1`, tenant, next, last, deleted)
		return err
	})
	if err != nil {
		return nil, stuck, err
	}
	return counts, -1, nil
}
