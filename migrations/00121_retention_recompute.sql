-- +goose Up
-- 每个分类保留最近一次“同时调整已有数据”的执行情况。事件索引由多个组织共享，超期事件在索引到期前持续按此记录清理。
CREATE TABLE retention_recomputes (
 tenant_id text NOT NULL REFERENCES tenants(id),
 category text NOT NULL,
 days integer NOT NULL CHECK(days BETWEEN 1 AND 3650),
 revision bigint NOT NULL,
 requested_by text NOT NULL,
 applied_at timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'running' CHECK(state IN ('running','completed')),
 records bigint NOT NULL DEFAULT 0,
 events bigint NOT NULL DEFAULT 0,
 checked_at timestamptz,
 finished_at timestamptz,
 PRIMARY KEY(tenant_id,category)
);
ALTER TABLE retention_recomputes ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_recomputes FORCE ROW LEVEL SECURITY;
CREATE POLICY retention_recompute_scope ON retention_recomputes
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));

-- 各分类的记录、到期字段和重算公式。t 为记录，$1 为新的保留时长。其他表的期限不由留存策略决定。
-- +goose StatementBegin
CREATE FUNCTION public.retained_records() RETURNS TABLE(category text,relation text,expiry text,formula text,condition text)
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public,pg_temp AS $$
 SELECT v.* FROM (VALUES
  ('operations','operation_audits','expires_at','t.created_at+$1','true'),
  ('operations','sensor_tasks','retain_until','t.created_at+$1','true'),
  ('operations','user_management_requests','expires_at','t.created_at+$1','true'),
  ('operations','sensor_management_requests','expires_at','t.created_at+$1','true'),
  ('operations','retention_changes','expires_at','t.created_at+$1','true'),
  ('operations','saved_search_changes','expires_at','t.created_at+$1','true'),
  ('operations','saved_searches','expires_at','t.updated_at+$1','NOT t.active'),
  ('operations','application_rule_revisions','expires_at','t.created_at+$1','true'),
  ('operations','correlation_rule_revisions','expires_at','t.created_at+$1','true'),
  ('operations','watchlist_revisions','expires_at','t.created_at+$1','true'),
  ('operations','decision_policy_revisions','expires_at','t.created_at+$1','true'),
  ('operations','decision_evaluations','expires_at','t.created_at+$1','true'),
  ('operations','decision_responses','expires_at','t.created_at+$1','true'),
  ('operations','decision_continuous_runs','expires_at','greatest(t.created_at+$1,t.confirmation_deadline)','true'),
  ('operations','decision_plan_reviews','expires_at','t.created_at+$1','true'),
  ('operations','rule_sync_runs','expires_at','t.created_at+$1','true'),
  ('operations','rule_rollouts','expires_at','t.created_at+$1','true'),
  ('operations','rule_releases','expires_at','t.created_at+$1','true'),
  ('operations','gateway_block_requests','expires_at','t.created_at+$1','true'),
  ('operations','playbook_runs','expires_at','t.created_at+$1','true'),
  ('operations','intelligence_history_jobs','expires_at','t.created_at+$1','true'),
  ('operations','response_emergencies','expires_at','coalesce(t.resumed_at,t.started_at)+$1','true'),
  ('operations','probe_enrollments','retain_until','t.expires_at+$1','true'),
  ('operations','probe_certificates','retain_until','greatest(t.created_at,t.not_after)+$1','true'),
  ('logins','login_audits','expires_at','t.created_at+$1','true'),
  ('notifications','notification_batches','expires_at','t.created_at+$1','true'),
  ('notifications','notification_deliveries','expires_at','t.created_at+$1','true'),
  ('notifications','notification_channel_versions','expires_at','t.created_at+$1','true'),
  ('notifications','notification_alert_episodes','expires_at','greatest(t.occurrence_at,t.due_at)+$1','true'),
  ('notifications','response_notification_outbox','expires_at','t.occurred_at+$1','true'),
  ('reports','analysis_jobs','expires_at','t.created_at+$1','t.kind<>''chat'''),
  ('reports','report_plan_runs','expires_at','t.created_at+$1','true'),
  ('models','analysis_jobs','expires_at','t.created_at+$1','t.kind=''chat'''),
  ('models','analysis_threads','expires_at','t.updated_at+$1','true'),
  ('models','model_provider_versions','expires_at','t.created_at+$1','true'),
  ('models','model_capability_checks','expires_at','t.created_at+$1','true'),
  ('models','alert_triage_jobs','expires_at','t.created_at+$1','true'),
  ('models','decision_triage_triggers','expires_at','t.created_at+$1','true'),
  ('models','response_plugin_generations','expires_at','t.created_at+$1','true'),
  ('models','rule_generation_jobs','expires_at','t.created_at+$1','true'),
  ('asset_history','inventory_history','expires_at','t.valid_from+$1','true'),
  ('incidents','incident_changes','expires_at','t.created_at+$1','true'),
  ('incidents','incidents','expires_at','coalesce((SELECT max(c.created_at) FROM public.incident_changes c WHERE c.tenant_id=t.tenant_id AND c.incident_id=t.id),t.created_at)+$1','true'),
  ('incidents','incident_task_changes','expires_at','t.created_at+$1','true'),
  ('incidents','incident_tasks','expires_at','coalesce((SELECT max(c.created_at) FROM public.incident_task_changes c WHERE c.tenant_id=t.tenant_id AND c.task_id=t.id),t.created_at)+$1','true'),
  ('incidents','incident_note_changes','expires_at','t.created_at+$1','true'),
  ('incidents','incident_notes','expires_at','coalesce((SELECT max(c.created_at) FROM public.incident_note_changes c WHERE c.tenant_id=t.tenant_id AND c.note_id=t.id),t.created_at)+$1','true'),
  ('alerts','alert_assessment_changes','expires_at','t.created_at+$1','true'),
  ('alerts','alert_assessments','expires_at','(SELECT max(c.created_at) FROM public.alert_assessment_changes c WHERE c.tenant_id=t.tenant_id AND c.event_id=t.event_id)+$1','EXISTS(SELECT 1 FROM public.alert_assessment_changes c WHERE c.tenant_id=t.tenant_id AND c.event_id=t.event_id)'),
  ('alerts','alert_source_periods','expires_at','t.received_at+$1','true'),
  ('alerts','watchlist_hits','expires_at','t.created_at+$1','true'),
  ('alerts','watchlist_hit_days','expires_at','((t.day+1)::timestamp AT TIME ZONE ''UTC'')+$1','true'),
  ('alerts','intelligence_hits','expires_at','t.observed_at+$1','t.record->>''dataset''=''alerts'''),
  ('network','intelligence_hits','expires_at','t.observed_at+$1','t.record->>''dataset''<>''alerts'''),
  ('network','sensor_quality_cursors','expires_at','t.evaluated_at+$1','true'),
  ('network','sensor_quality_outbox','expires_at','t.created_at+$1','true'),
  ('pcap','packet_archives','expires_at','t.created_at+$1','true'),
  ('pcap','replay_samples','expires_at','t.created_at+$1','true')
 ) v(category,relation,expiry,formula,condition)
$$;

-- 应用账号不能直接修改历史记录。函数只改本组织记录的到期时间，每张表每次最多处理 p_limit 行，返回改动行数。
CREATE FUNCTION public.recompute_retention(p_category text,p_days integer,p_limit integer) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE scope text := current_setting('starbeacon.tenant_id',true); item record; changed bigint; total bigint := 0;
BEGIN
 IF scope IS NULL OR scope='' OR p_days NOT BETWEEN 1 AND 3650 OR p_limit NOT BETWEEN 1 AND 50000 THEN
  RAISE EXCEPTION 'invalid_retention_recompute' USING ERRCODE='22023';
 END IF;
 FOR item IN SELECT * FROM public.retained_records() r WHERE r.category=p_category LOOP
  EXECUTE format('UPDATE public.%1$I t SET %2$I=%3$s WHERE t.tenant_id=$2 AND t.ctid=ANY(ARRAY(
   SELECT t.ctid FROM public.%1$I t WHERE t.tenant_id=$2 AND (%4$s) AND t.%2$I IS DISTINCT FROM %3$s LIMIT $3 FOR UPDATE SKIP LOCKED))',
   item.relation,item.expiry,item.formula,item.condition) USING make_interval(days=>p_days),scope,p_limit;
  GET DIAGNOSTICS changed = ROW_COUNT;
  total := total+changed;
 END LOOP;
 RETURN total;
END $$;

-- 发布前的影响：期限会改变的记录数，以及改变后立即到期的记录数。
CREATE FUNCTION public.retention_impact(p_category text,p_days integer,OUT records bigint,OUT expiring bigint)
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE scope text := current_setting('starbeacon.tenant_id',true); item record; one bigint; two bigint;
BEGIN
 records := 0; expiring := 0;
 IF scope IS NULL OR scope='' OR p_days NOT BETWEEN 1 AND 3650 THEN
  RAISE EXCEPTION 'invalid_retention_recompute' USING ERRCODE='22023';
 END IF;
 FOR item IN SELECT * FROM public.retained_records() r WHERE r.category=p_category LOOP
  EXECUTE format('SELECT count(*),count(*) FILTER(WHERE v.next<=now()) FROM (SELECT %3$s AS next,t.%2$I AS prior FROM public.%1$I t
   WHERE t.tenant_id=$2 AND (%4$s)) v WHERE v.prior IS DISTINCT FROM v.next',
   item.relation,item.expiry,item.formula,item.condition) INTO one,two USING make_interval(days=>p_days),scope;
  records := records+one; expiring := expiring+two;
 END LOOP;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.retained_records(),public.recompute_retention(text,integer,integer),public.retention_impact(text,integer) FROM PUBLIC;

-- +goose Down
DROP FUNCTION public.retention_impact(text,integer),public.recompute_retention(text,integer,integer),public.retained_records();
DROP TABLE retention_recomputes;
