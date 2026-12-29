package admin

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/retention"
	"github.com/kkx600/StarBeacon/internal/store"
	"golang.org/x/crypto/bcrypt"
)

func Bootstrap(ctx context.Context, p *store.Postgres, tenant, name, username, password, role string) error {
	if !contract.ValidID(tenant) || len(username) < 3 || len(username) > 64 || len(password) < 12 || len(password) > 72 || (role != "admin" && role != "viewer") {
		return fmt.Errorf("租户、账号或密码格式不合法")
	}
	hash, e := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if e != nil {
		return e
	}
	return p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, "INSERT INTO tenants(id,name) VALUES($1,$2) ON CONFLICT(id) DO NOTHING", tenant, name); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, "INSERT INTO users(id,tenant_id,username,password_hash,role) VALUES($1,$2,$3,$4,$5)", store.RandomID("user_"), tenant, username, string(hash), role); e != nil {
			return e
		}
		for _, category := range retention.Catalog() {
			if _, e := tx.Exec(ctx, "INSERT INTO retention_policies(tenant_id,category,days) VALUES($1,$2,180) ON CONFLICT DO NOTHING", tenant, category.ID); e != nil {
				return e
			}
		}
		return nil
	})
}
func BootstrapIfMissing(ctx context.Context, p *store.Postgres, tenant, name, username, password, role string) error {
	u, hash, e := p.Password(ctx, username)
	if e == nil {
		if u.TenantID != tenant || u.Role != role || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
			return fmt.Errorf("账号已经存在且配置不匹配；不会重置密码")
		}
		return nil
	}
	if !errors.Is(e, model.ErrUnauthenticated) {
		return e
	}
	return Bootstrap(ctx, p, tenant, name, username, password, role)
}
func CreateRuntimeRole(ctx context.Context, p *store.Postgres, password string) error {
	if len(password) < 24 {
		return fmt.Errorf("运行账号密码长度不足")
	}
	tx, e := p.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var exists bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='starbeacon_app')").Scan(&exists); e != nil {
		return e
	}
	statement := "CREATE ROLE starbeacon_app LOGIN NOSUPERUSER NOBYPASSRLS"
	if exists {
		// 重新安装时账号沿用原来的密码。密码一致时不改动，避免要求迁移账号能管理它。
		statement = ""
		config := p.Pool.Config().ConnConfig.Copy()
		config.User, config.Password = "starbeacon_app", password
		connection, e := pgx.ConnectConfig(ctx, config)
		var refused *pgconn.PgError
		if e == nil {
			_ = connection.Close(ctx)
		} else if errors.As(e, &refused) && refused.Code == "28P01" {
			statement = "ALTER ROLE starbeacon_app"
		}
	}
	if statement != "" {
		// 由 PostgreSQL format 的 %L 转义密码，避免将输入拼入角色 DDL。
		var ddl string
		if e = tx.QueryRow(ctx, "SELECT format($1::text || ' PASSWORD %L', $2::text)", statement, password).Scan(&ddl); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, ddl); e != nil {
			return e
		}
	}
	var database string
	if e = tx.QueryRow(ctx, "SELECT current_database()").Scan(&database); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "GRANT CONNECT ON DATABASE "+pgx.Identifier{database}.Sanitize()+" TO starbeacon_app"); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT USAGE ON SCHEMA public TO starbeacon_app;
		GRANT SELECT ON tenants,users,retention_policies TO starbeacon_app;
		GRANT SELECT,INSERT,DELETE ON sessions TO starbeacon_app;
		GRANT SELECT,UPDATE ON sensors TO starbeacon_app;
		GRANT SELECT,INSERT,UPDATE ON routes TO starbeacon_app;
		GRANT SELECT,INSERT ON operation_audits TO starbeacon_app;
		GRANT SELECT,INSERT ON login_audits TO starbeacon_app;
		GRANT USAGE ON SEQUENCE operation_audits_id_seq,login_audits_id_seq TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON sensor_tasks TO starbeacon_app; GRANT SELECT,INSERT ON rule_packages,builtin_rule_versions TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON sealed_rule_texts TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON replay_samples TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON sensor_groups,sensor_health_thresholds TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON sensor_management_requests TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON probe_enrollments,probe_certificates TO starbeacon_app; GRANT EXECUTE ON FUNCTION public.register_managed_probe(text,text,text,text,text) TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON tls_key_batches TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON saved_searches TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON saved_search_changes TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON application_rules TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON application_rule_revisions TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON correlation_rules TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON correlation_rule_revisions TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT ON response_plugin_versions TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT ON response_plugin_jobs TO starbeacon_app; GRANT SELECT,INSERT,UPDATE ON response_plugin_assignments TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON watchlists TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON watchlist_revisions TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON decision_policies TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON decision_policy_revisions TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON decision_evaluations TO starbeacon_app; GRANT SELECT,INSERT ON decision_response_approvals TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON response_requests TO starbeacon_app; GRANT SELECT,INSERT,UPDATE ON response_device_scopes TO starbeacon_app; GRANT SELECT,INSERT ON decision_gateway_origins TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON decision_responses TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON response_watchlist_checks TO starbeacon_app`); e != nil {
		return e
	}
	// 命中记录不授予改写权限；处理日计数由登记事务更新登记数和截断时刻。
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON watchlist_hits TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON watchlist_hit_days TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON decision_continuous_runs,decision_plan_reviews TO starbeacon_app;
		GRANT SELECT,INSERT,UPDATE ON decision_automation_settings TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON response_emergencies TO starbeacon_app;
		GRANT SELECT,INSERT,UPDATE ON response_emergency_revocations TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON playbooks TO starbeacon_app;
		GRANT SELECT,INSERT ON playbook_revisions TO starbeacon_app;
		GRANT SELECT,INSERT,UPDATE,DELETE ON playbook_runs TO starbeacon_app;
		GRANT SELECT,INSERT ON playbook_run_events TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON rule_sync_plans TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON rule_sync_runs TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON decision_triage_triggers TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON rule_rollouts,rule_rollout_targets,upgrade_rollouts,upgrade_rollout_targets TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON rule_releases TO starbeacon_app;
		GRANT SELECT,INSERT ON rule_release_artifacts TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON inventory_objects,group_asset_grants,group_risk_grants,group_asset_impact_grants,group_operations_grants,group_alert_grants,registered_asset_counts TO starbeacon_app;
	 GRANT SELECT,INSERT ON inventory_history,report_group_assets TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON ingest_sources,alert_source_memberships TO starbeacon_app;
		GRANT SELECT,INSERT,UPDATE,DELETE ON ingest_source_receipts,ingest_source_quality,ingest_source_positions,alert_source_periods TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON notification_channels TO starbeacon_app; GRANT SELECT,INSERT ON notification_channel_versions,notification_batches TO starbeacon_app; GRANT SELECT,INSERT,UPDATE ON notification_deliveries TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON response_notification_outbox TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON model_providers,model_capability_checks,model_task_routes TO starbeacon_app; GRANT SELECT,INSERT ON model_provider_versions TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON report_publications,report_impact_generations TO starbeacon_app; GRANT SELECT,INSERT ON report_risk_snapshots TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON sensor_metrics TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT ON metering_domains TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON probe_lifecycles TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON notification_alert_episodes TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON triage_calibrations,response_devices TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON response_device_executors TO starbeacon_app; GRANT SELECT,INSERT,UPDATE ON raw_archive_cursors TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON raw_archive_hours,raw_archive_resends TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON analysis_threads,analysis_jobs TO starbeacon_app;
	 GRANT SELECT,INSERT,UPDATE,DELETE ON analysis_attachments TO starbeacon_app;
	 GRANT SELECT,INSERT ON analysis_actions TO starbeacon_app;
	 GRANT USAGE ON SCHEMA starbeacon_jobs TO starbeacon_app;
	 GRANT SELECT,INSERT,UPDATE,DELETE ON starbeacon_jobs.river_job,starbeacon_jobs.river_queue,starbeacon_jobs.river_leader TO starbeacon_app;
	 REVOKE INSERT,UPDATE,DELETE ON starbeacon_jobs.river_migration FROM starbeacon_app;
	 GRANT SELECT ON starbeacon_jobs.river_migration TO starbeacon_app;
	 GRANT USAGE,SELECT ON SEQUENCE starbeacon_jobs.river_job_id_seq TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON report_plans,report_plan_runs TO starbeacon_app; GRANT DELETE ON report_plan_runs TO starbeacon_app; GRANT EXECUTE ON FUNCTION public.lock_report_plan_owner(text) TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON alert_assessments TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON alert_assessment_changes TO starbeacon_app; GRANT SELECT ON alert_workflow_projection TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON rule_generation_jobs,alert_triage_jobs,response_plugin_generations TO starbeacon_app; GRANT SELECT,INSERT ON rule_sid_registry TO starbeacon_app; GRANT SELECT,INSERT,UPDATE ON rule_sid_state TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON gateway_block_settings,gateway_block_policies TO starbeacon_app; GRANT SELECT,INSERT,UPDATE,DELETE ON gateway_block_requests TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON packet_archives TO starbeacon_app;
		GRANT SELECT,INSERT,UPDATE ON packet_archive_flow_indexes TO starbeacon_app;
		GRANT SELECT,INSERT,UPDATE,DELETE ON packet_session_outbox TO starbeacon_app;
		GRANT EXECUTE ON FUNCTION public.lock_packet_sensor(text,text) TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON packet_analysis_jobs TO starbeacon_app;
		GRANT SELECT,INSERT ON packet_analysis_frames,packet_analysis_derivations TO starbeacon_app;
		GRANT SELECT,INSERT,DELETE ON packet_analysis_downloads TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON incidents TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON incident_changes TO starbeacon_app; GRANT SELECT,INSERT ON incident_alert_links TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON incident_workflow_settings TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON intelligence_sources,intelligence_memberships,intelligence_history_jobs,intelligence_gaps TO starbeacon_app;
	 GRANT SELECT,INSERT ON intelligence_versions,intelligence_syncs,intelligence_hits TO starbeacon_app;
	 GRANT UPDATE(reparsed_suffix,reparsed_fingerprint) ON intelligence_versions TO starbeacon_app;
	 GRANT DELETE ON intelligence_syncs,intelligence_history_jobs,intelligence_hits,intelligence_gaps TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON rule_sources,rule_source_metadata TO starbeacon_app;
	 GRANT SELECT,INSERT ON rule_source_snapshots,rule_source_versions TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON alert_pipeline_samples TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON protocol_qualifications TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT ON incident_postmortems TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON incident_tasks TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON incident_task_changes TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON incident_notes TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON incident_note_changes TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON sensor_quality_cursors,sensor_quality_outbox TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON user_management_requests TO starbeacon_app; GRANT EXECUTE ON FUNCTION public.save_tenant_user(text,text,text,text,text,boolean,bigint,text,jsonb), public.save_tenant_user(text,text,text,text,text,boolean,bigint,text,jsonb,boolean), public.save_tenant_user(text,text,text,text,text,boolean,bigint,text,jsonb,boolean,boolean), public.lock_incident_user(text,text,bigint) TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON password_attempts TO starbeacon_app; GRANT EXECUTE ON FUNCTION public.create_tenant_session(text,text,bigint,text,text),public.change_tenant_password(text,bigint,text,text,bigint,text,text,jsonb) TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE ON governance_roles,governance_identity_links,governance_group_mappings,governance_services TO starbeacon_app;
	 GRANT EXECUTE ON FUNCTION public.project_governance_user(text,text,boolean,boolean,boolean,boolean,timestamptz,boolean) TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON governance_audit_archives TO starbeacon_app;
	 GRANT SELECT,INSERT,UPDATE ON governance_audit_holds TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT UPDATE ON retention_policies TO starbeacon_app; GRANT SELECT,INSERT,DELETE ON retention_previews TO starbeacon_app; GRANT SELECT,INSERT ON retention_changes TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON mcp_bindings,mcp_tasks TO starbeacon_app; GRANT SELECT,INSERT ON mcp_auth_routes TO starbeacon_app`); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `GRANT DELETE ON operation_audits,login_audits,sensor_tasks,inventory_history,retention_changes,notification_deliveries,notification_batches,notification_channel_versions,model_capability_checks,model_provider_versions,analysis_jobs,analysis_threads,routes TO starbeacon_app; GRANT SELECT,INSERT,UPDATE ON retention_maintenance,retention_recomputes TO starbeacon_app; GRANT EXECUTE ON FUNCTION public.recompute_retention(text,integer,integer),public.retention_impact(text,integer) TO starbeacon_app`); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
