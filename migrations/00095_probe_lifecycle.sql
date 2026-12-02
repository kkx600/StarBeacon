-- +goose Up
ALTER TABLE sensors ADD COLUMN lifecycle_state text NOT NULL DEFAULT '' CHECK(lifecycle_state IN ('','draining','retired'));
ALTER TABLE sensors ADD COLUMN initial_capture_settings jsonb CHECK(jsonb_typeof(initial_capture_settings)='object');
CREATE TABLE probe_lifecycles (
 tenant_id text NOT NULL, sensor_id text NOT NULL, registration_id text NOT NULL, id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('retire','migrate')), target_tenant_id text NOT NULL DEFAULT '',
 task_id text, settings_sha256 text NOT NULL, capture_settings jsonb,
 created_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz, grant_until timestamptz,
 PRIMARY KEY(tenant_id,sensor_id,registration_id), UNIQUE(tenant_id,id),
 FOREIGN KEY(tenant_id,sensor_id,registration_id) REFERENCES sensors(tenant_id,id,registration_id),
 CHECK((kind='migrate')=(target_tenant_id<>'') AND target_tenant_id<>tenant_id),
 CHECK((grant_until IS NULL)=(capture_settings IS NULL)),
 CHECK(grant_until IS NULL OR (kind='migrate' AND finished_at IS NOT NULL))
);
ALTER TABLE probe_lifecycles ENABLE ROW LEVEL SECURITY;
ALTER TABLE probe_lifecycles FORCE ROW LEVEL SECURITY;
CREATE POLICY probe_lifecycle_scope ON probe_lifecycles
 USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE probe_enrollments ADD COLUMN transfer_id text;
CREATE UNIQUE INDEX probe_transfer_redeemed ON probe_enrollments(tenant_id,transfer_id) WHERE transfer_id IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION guard_probe_lifecycle_task() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
DECLARE locked_state text;
BEGIN
 IF NEW.kind NOT IN ('probe.drain','diagnostics','response.read','response.isolation.read','response.revoke','response.release','gateway.revoke_flow') THEN
  SELECT lifecycle_state INTO locked_state FROM public.sensors
   WHERE tenant_id=NEW.tenant_id AND id=NEW.sensor_id AND registration_id=NEW.registration_id FOR SHARE;
  IF locked_state<>'' THEN
   RAISE EXCEPTION 'probe lifecycle prevents new device work' USING ERRCODE='23505';
  END IF;
 END IF;
 RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER probe_lifecycle_task BEFORE INSERT ON sensor_tasks FOR EACH ROW EXECUTE FUNCTION guard_probe_lifecycle_task();

-- +goose Down
DROP TRIGGER probe_lifecycle_task ON sensor_tasks;
DROP FUNCTION guard_probe_lifecycle_task();
DROP INDEX probe_transfer_redeemed;
ALTER TABLE probe_enrollments DROP COLUMN transfer_id;
DROP TABLE probe_lifecycles;
ALTER TABLE sensors DROP COLUMN initial_capture_settings,DROP COLUMN lifecycle_state;
