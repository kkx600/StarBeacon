-- +goose Up
CREATE INDEX operation_trace_request ON operation_audits(tenant_id,request_id,created_at DESC,id DESC);
CREATE INDEX operation_trace_object ON operation_audits(tenant_id,object_id,created_at DESC,id DESC);
CREATE INDEX analysis_business_window ON analysis_jobs(tenant_id,created_at DESC) WHERE provider_id IS NOT NULL;
CREATE INDEX triage_business_window ON alert_triage_jobs(tenant_id,created_at DESC);
CREATE INDEX rule_generation_business_window ON rule_generation_jobs(tenant_id,created_at DESC);
CREATE INDEX notification_trace_alerts ON notification_batches USING gin ((message->'alerts') jsonb_path_ops);

-- +goose Down
DROP INDEX notification_trace_alerts,rule_generation_business_window,triage_business_window,analysis_business_window,operation_trace_object,operation_trace_request;
