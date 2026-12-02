-- +goose Up
ALTER TABLE users ADD COLUMN governance_role text NOT NULL DEFAULT '',
 ADD COLUMN federated boolean NOT NULL DEFAULT false, ADD COLUMN federated_until timestamptz;
ALTER TABLE login_audits ADD COLUMN mfa_verified boolean NOT NULL DEFAULT false;

CREATE TABLE governance_roles (
 tenant_id text NOT NULL REFERENCES tenants(id), id text NOT NULL, name text NOT NULL,
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0), enabled boolean NOT NULL DEFAULT true,
 permissions jsonb NOT NULL CHECK(jsonb_typeof(permissions)='array' AND jsonb_array_length(permissions) BETWEEN 1 AND 8),
 asset_group_id text NOT NULL DEFAULT '', PRIMARY KEY(tenant_id,id)
);
CREATE TABLE governance_identity_links (
 tenant_id text NOT NULL REFERENCES tenants(id), user_id text NOT NULL REFERENCES users(id),
 issuer text NOT NULL, subject text NOT NULL, enabled boolean NOT NULL,
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 PRIMARY KEY(tenant_id,user_id), UNIQUE(tenant_id,issuer,subject)
);
CREATE TABLE governance_group_mappings (
 tenant_id text NOT NULL REFERENCES tenants(id), group_path text NOT NULL, role_id text NOT NULL,
 priority integer NOT NULL CHECK(priority BETWEEN 1 AND 1000), enabled boolean NOT NULL,
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0), PRIMARY KEY(tenant_id,group_path)
);
ALTER TABLE governance_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE governance_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY governance_roles_scope ON governance_roles USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE governance_identity_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE governance_identity_links FORCE ROW LEVEL SECURITY;
CREATE POLICY governance_identity_links_scope ON governance_identity_links USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
ALTER TABLE governance_group_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE governance_group_mappings FORCE ROW LEVEL SECURITY;
CREATE POLICY governance_group_mappings_scope ON governance_group_mappings USING(tenant_id=current_setting('starbeacon.tenant_id',true)) WITH CHECK(tenant_id=current_setting('starbeacon.tenant_id',true));
CREATE INDEX governance_user_role ON users(tenant_id,governance_role) WHERE governance_role<>'';
CREATE INDEX governance_federated_expiry ON users(tenant_id,federated_until) WHERE federated AND federated_until IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION public.project_governance_user(p_id text,p_role text,p_admin boolean,p_policy boolean,p_incident boolean,
 p_federated boolean,p_until timestamptz,p_refresh boolean) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE scope text := current_setting('starbeacon.tenant_id',true); prior public.users%ROWTYPE; new_role text;
BEGIN
 IF scope IS NULL OR scope='' OR p_id !~ '^[a-z0-9][a-z0-9_-]{0,63}$' OR p_role !~ '^[a-z0-9][a-z0-9_-]{0,63}$'
    OR (NOT p_federated AND p_until IS NOT NULL) OR
    (p_until IS NOT NULL AND (p_until<=clock_timestamp() OR p_until>clock_timestamp()+interval '31 minutes'))
    OR (p_federated AND p_until IS NULL AND (p_admin OR p_policy OR p_incident)) THEN
  RAISE EXCEPTION 'invalid_governance_projection' USING ERRCODE='22023';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(scope||'/users',0));
 SELECT * INTO prior FROM public.users WHERE tenant_id=scope AND id=p_id FOR UPDATE;
 IF NOT FOUND OR (prior.federated AND NOT p_federated) THEN RETURN false; END IF;
 IF prior.active AND prior.role='admin' AND NOT prior.federated AND (NOT p_admin OR p_federated) AND NOT EXISTS(
    SELECT 1 FROM public.users WHERE tenant_id=scope AND id<>p_id AND active AND role='admin' AND NOT federated
 ) THEN
  RAISE EXCEPTION 'last_local_admin' USING ERRCODE='P0004';
 END IF;
 new_role := CASE WHEN p_admin THEN 'admin' ELSE 'viewer' END;
 IF p_refresh OR prior.role<>new_role OR prior.governance_role<>p_role OR prior.federated<>p_federated
    OR prior.decision_policy_access<>p_policy OR prior.incident_access<>p_incident THEN
  UPDATE public.users SET role=new_role,governance_role=p_role,decision_policy_access=p_policy,
   incident_access=p_incident,federated=p_federated,federated_until=p_until,revision=revision+1,updated_at=clock_timestamp()
   WHERE tenant_id=scope AND id=p_id;
  DELETE FROM public.sessions WHERE user_id=p_id;
 ELSE
  UPDATE public.users SET federated_until=p_until WHERE tenant_id=scope AND id=p_id;
 END IF;
 RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.project_governance_user(text,text,boolean,boolean,boolean,boolean,timestamptz,boolean) FROM PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM users WHERE federated OR governance_role<>'') THEN
  RAISE EXCEPTION '请先迁出已联邦绑定或分配角色的账号，再回退身份治理迁移';
 END IF;
END $$;
-- +goose StatementEnd
DROP FUNCTION public.project_governance_user(text,text,boolean,boolean,boolean,boolean,timestamptz,boolean);
DROP INDEX governance_federated_expiry;
DROP INDEX governance_user_role;
DROP TABLE governance_group_mappings,governance_identity_links,governance_roles;
ALTER TABLE login_audits DROP COLUMN mfa_verified;
ALTER TABLE users DROP COLUMN federated_until,DROP COLUMN federated,DROP COLUMN governance_role;
