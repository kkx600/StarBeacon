-- +goose Up
-- 限速的渠道会积压大量投递。投递记录渠道后，领取时先选可以发送的渠道，不再逐条关联全部积压。
ALTER TABLE notification_deliveries NO FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_batches NO FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_deliveries ADD COLUMN channel_id text;
UPDATE notification_deliveries d SET channel_id=b.channel_id FROM notification_batches b WHERE b.tenant_id=d.tenant_id AND b.id=d.batch_id;
ALTER TABLE notification_deliveries ALTER COLUMN channel_id SET NOT NULL;
ALTER TABLE notification_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_batches FORCE ROW LEVEL SECURITY;
DROP INDEX notification_pending;
CREATE INDEX notification_pending ON notification_deliveries(tenant_id,channel_id,urgent DESC,next_attempt_at,id) WHERE state IN ('queued','retry');
-- 审计转发由触发器写入投递记录，同样要带上渠道。
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.enqueue_syslog_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 category text;
 entry jsonb;
 field text;
 maximum integer;
 clipped boolean := false;
 destination record;
 batch_key text;
 batch_id text;
 delivery_id text;
 expiry timestamptz;
 inserted integer;
BEGIN
 IF NEW.tenant_id IS NULL THEN RETURN NEW; END IF;
 IF TG_TABLE_NAME='operation_audits' THEN
  category := 'operations';
  entry := jsonb_build_object('id',NEW.id::text,'actor',NEW.user_id,'action',NEW.action,'object_id',NEW.object_id);
 ELSE
  category := 'logins';
  entry := jsonb_build_object('id',NEW.id::text,'actor',NEW.username,'action','auth.password_verification','object_id','',
   'success',NEW.success,'phase',NEW.phase);
 END IF;
 entry := entry || jsonb_build_object('stream',category,'timestamp',NEW.created_at,'request_id',NEW.request_id,
  'source_ip',NEW.source_ip,'user_agent',NEW.user_agent);
 FOREACH field IN ARRAY ARRAY['actor','action','object_id','request_id','source_ip','user_agent'] LOOP
  maximum := CASE field WHEN 'actor' THEN 256 WHEN 'object_id' THEN 1024 WHEN 'source_ip' THEN 45 WHEN 'user_agent' THEN 512 ELSE 128 END;
  clipped := clipped OR length(entry->>field)>maximum OR (entry->>field) ~ '[[:cntrl:]]';
  entry := jsonb_set(entry,ARRAY[field],to_jsonb(regexp_replace(left(entry->>field,maximum),'[[:cntrl:]]',' ','g')));
 END LOOP;
 entry := entry || jsonb_build_object('truncated',clipped);
 -- 冒号保留为内部来源命名空间，探针上报的合法批次标识不能与其碰撞。
 batch_key := 'audit:' || category || ':' || NEW.id::text;
 expiry := LEAST(NEW.expires_at,now()+make_interval(days=>COALESCE(
  (SELECT rp.days FROM public.retention_policies rp WHERE rp.tenant_id=NEW.tenant_id AND rp.category='notifications'),180)));
 FOR destination IN SELECT id,revision,enabled,muted_until FROM public.notification_channels
  WHERE tenant_id=NEW.tenant_id AND kind IN ('syslog_tls','syslog_tcp') AND streams ? category
  ORDER BY id LIMIT 50 FOR SHARE LOOP
  batch_id := 'audit_notice_' || md5(NEW.tenant_id || '/' || batch_key || '/' || destination.id);
  delivery_id := 'audit_delivery_' || md5(batch_id);
  INSERT INTO public.notification_batches(tenant_id,id,upstream_batch_id,channel_id,channel_revision,message,expires_at)
   VALUES(NEW.tenant_id,batch_id,batch_key,destination.id,destination.revision,
    jsonb_build_object('tenant_id',NEW.tenant_id,'batch_id','audit_' || category || '_' || NEW.id::text,
     'created_at',clock_timestamp(),'alerts','[]'::jsonb,'logs',jsonb_build_array(entry),'test',false),expiry)
   ON CONFLICT(tenant_id,upstream_batch_id,channel_id) DO NOTHING;
  GET DIAGNOSTICS inserted=ROW_COUNT;
  IF inserted=1 THEN
   INSERT INTO public.notification_deliveries(tenant_id,id,batch_id,channel_id,recipient,state,expires_at)
    VALUES(NEW.tenant_id,delivery_id,batch_id,destination.id,'',CASE WHEN destination.enabled AND
     (destination.muted_until IS NULL OR destination.muted_until<=now()) THEN 'queued' ELSE 'suppressed' END,expiry);
  END IF;
 END LOOP;
 RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.enqueue_syslog_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 category text;
 entry jsonb;
 field text;
 maximum integer;
 clipped boolean := false;
 destination record;
 batch_key text;
 batch_id text;
 delivery_id text;
 expiry timestamptz;
 inserted integer;
BEGIN
 IF NEW.tenant_id IS NULL THEN RETURN NEW; END IF;
 IF TG_TABLE_NAME='operation_audits' THEN
  category := 'operations';
  entry := jsonb_build_object('id',NEW.id::text,'actor',NEW.user_id,'action',NEW.action,'object_id',NEW.object_id);
 ELSE
  category := 'logins';
  entry := jsonb_build_object('id',NEW.id::text,'actor',NEW.username,'action','auth.password_verification','object_id','',
   'success',NEW.success,'phase',NEW.phase);
 END IF;
 entry := entry || jsonb_build_object('stream',category,'timestamp',NEW.created_at,'request_id',NEW.request_id,
  'source_ip',NEW.source_ip,'user_agent',NEW.user_agent);
 FOREACH field IN ARRAY ARRAY['actor','action','object_id','request_id','source_ip','user_agent'] LOOP
  maximum := CASE field WHEN 'actor' THEN 256 WHEN 'object_id' THEN 1024 WHEN 'source_ip' THEN 45 WHEN 'user_agent' THEN 512 ELSE 128 END;
  clipped := clipped OR length(entry->>field)>maximum OR (entry->>field) ~ '[[:cntrl:]]';
  entry := jsonb_set(entry,ARRAY[field],to_jsonb(regexp_replace(left(entry->>field,maximum),'[[:cntrl:]]',' ','g')));
 END LOOP;
 entry := entry || jsonb_build_object('truncated',clipped);
 -- 冒号保留为内部来源命名空间，探针上报的合法批次标识不能与其碰撞。
 batch_key := 'audit:' || category || ':' || NEW.id::text;
 expiry := LEAST(NEW.expires_at,now()+make_interval(days=>COALESCE(
  (SELECT rp.days FROM public.retention_policies rp WHERE rp.tenant_id=NEW.tenant_id AND rp.category='notifications'),180)));
 FOR destination IN SELECT id,revision,enabled,muted_until FROM public.notification_channels
  WHERE tenant_id=NEW.tenant_id AND kind IN ('syslog_tls','syslog_tcp') AND streams ? category
  ORDER BY id LIMIT 50 FOR SHARE LOOP
  batch_id := 'audit_notice_' || md5(NEW.tenant_id || '/' || batch_key || '/' || destination.id);
  delivery_id := 'audit_delivery_' || md5(batch_id);
  INSERT INTO public.notification_batches(tenant_id,id,upstream_batch_id,channel_id,channel_revision,message,expires_at)
   VALUES(NEW.tenant_id,batch_id,batch_key,destination.id,destination.revision,
    jsonb_build_object('tenant_id',NEW.tenant_id,'batch_id','audit_' || category || '_' || NEW.id::text,
     'created_at',clock_timestamp(),'alerts','[]'::jsonb,'logs',jsonb_build_array(entry),'test',false),expiry)
   ON CONFLICT(tenant_id,upstream_batch_id,channel_id) DO NOTHING;
  GET DIAGNOSTICS inserted=ROW_COUNT;
  IF inserted=1 THEN
   INSERT INTO public.notification_deliveries(tenant_id,id,batch_id,recipient,state,expires_at)
    VALUES(NEW.tenant_id,delivery_id,batch_id,'',CASE WHEN destination.enabled AND
     (destination.muted_until IS NULL OR destination.muted_until<=now()) THEN 'queued' ELSE 'suppressed' END,expiry);
  END IF;
 END LOOP;
 RETURN NEW;
END;
$$;
-- +goose StatementEnd
DROP INDEX notification_pending;
ALTER TABLE notification_deliveries DROP COLUMN channel_id;
CREATE INDEX notification_pending ON notification_deliveries(tenant_id,urgent DESC,next_attempt_at,id) WHERE state IN ('queued','retry');
