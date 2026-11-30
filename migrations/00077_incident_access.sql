-- +goose Up
ALTER TABLE users ADD COLUMN incident_access boolean NOT NULL DEFAULT false;
-- 新权限通过用户修订更新和会话撤销生效，既有函数保留向后兼容。
-- +goose StatementBegin
CREATE FUNCTION public.save_tenant_user(p_actor text,p_id text,p_username text,p_password_hash text,p_role text,p_active boolean,p_revision bigint,p_request text,p_context jsonb,p_decision_policy_access boolean,p_incident_access boolean)
RETURNS TABLE(id text,username text,role text,active boolean,revision bigint,created_at timestamptz,updated_at timestamptz,decision_policy_access boolean,incident_access boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE scope text := current_setting('starbeacon.tenant_id',true); prior public.users%ROWTYPE; actor public.users%ROWTYPE; total bigint; policy_access boolean; case_access boolean;
BEGIN
 IF scope IS NULL OR scope='' OR p_id IS NULL OR p_id !~ '^[a-z0-9][a-z0-9_-]{0,63}$' OR p_role IS NULL OR p_role NOT IN('admin','viewer') OR p_active IS NULL OR p_revision IS NULL OR p_revision<0 OR p_revision>=1000000 OR p_request IS NULL OR p_request !~ '^[a-z0-9][a-z0-9_-]{0,63}$' THEN RAISE EXCEPTION 'invalid_user' USING ERRCODE='22023'; END IF;
 IF p_context IS NULL OR jsonb_typeof(p_context)<>'object' OR octet_length(p_context::text)>16384 THEN RAISE EXCEPTION 'invalid_audit_context' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(scope||'/users',0));
 SELECT u.* INTO actor FROM public.users u JOIN public.tenants t ON t.id=u.tenant_id WHERE u.tenant_id=scope AND u.id=p_actor AND u.active AND u.role='admin' AND t.active FOR UPDATE OF u,t;
 IF NOT FOUND THEN RAISE EXCEPTION 'actor_unavailable' USING ERRCODE='42501'; END IF;
 IF p_revision=0 THEN
  IF p_username IS NULL OR octet_length(p_username)<3 OR octet_length(p_username)>64 OR p_username<>btrim(p_username) OR p_username ~ '[[:cntrl:]]' OR p_password_hash IS NULL OR p_password_hash !~ '^\$2[aby]\$10\$[./A-Za-z0-9]{53}$' THEN RAISE EXCEPTION 'invalid_user' USING ERRCODE='22023'; END IF;
  SELECT count(*) INTO total FROM public.users u WHERE u.tenant_id=scope;
  IF total>=500 THEN RAISE EXCEPTION 'user_quota' USING ERRCODE='P0003'; END IF;
  INSERT INTO public.users(id,tenant_id,username,password_hash,role,active,decision_policy_access,incident_access) VALUES(p_id,scope,p_username,p_password_hash,p_role,p_active,COALESCE(p_decision_policy_access,false),COALESCE(p_incident_access,false));
 ELSE
  IF p_username<>'' OR p_password_hash<>'' OR p_username IS NULL OR p_password_hash IS NULL THEN RAISE EXCEPTION 'credential_change_not_supported' USING ERRCODE='22023'; END IF;
  SELECT u.* INTO prior FROM public.users u WHERE u.tenant_id=scope AND u.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'user_not_found' USING ERRCODE='P0002'; END IF;
  IF prior.revision<>p_revision THEN RAISE EXCEPTION 'user_conflict' USING ERRCODE='40001'; END IF;
  policy_access := COALESCE(p_decision_policy_access,prior.decision_policy_access);
  case_access := COALESCE(p_incident_access,prior.incident_access);
  IF p_id=p_actor AND (NOT p_active OR p_role<>'admin' OR prior.decision_policy_access<>policy_access OR prior.incident_access<>case_access) THEN RAISE EXCEPTION 'current_user_protected' USING ERRCODE='P0004'; END IF;
  IF prior.role=p_role AND prior.active=p_active AND prior.decision_policy_access=policy_access AND prior.incident_access=case_access THEN RAISE EXCEPTION 'user_unchanged' USING ERRCODE='22023'; END IF;
  UPDATE public.users u SET role=p_role,active=p_active,decision_policy_access=policy_access,incident_access=case_access,revision=u.revision+1,updated_at=clock_timestamp() WHERE u.tenant_id=scope AND u.id=p_id;
  DELETE FROM public.sessions s WHERE s.user_id=p_id;
 END IF;
 INSERT INTO public.operation_audits(tenant_id,user_id,action,object_id,request_id,source_ip,user_agent,expires_at) VALUES(scope,p_actor,CASE WHEN p_revision=0 THEN 'users.create' ELSE 'users.change' END,p_id,COALESCE(NULLIF(p_context->>'request_id',''),p_request),COALESCE(p_context->>'source_ip',''),COALESCE(p_context->>'user_agent',''),now()+make_interval(days=>COALESCE((SELECT r.days FROM public.retention_policies r WHERE r.tenant_id=scope AND r.category='operations'),180)));
 RETURN QUERY SELECT u.id,u.username,u.role,u.active,u.revision,u.created_at,u.updated_at,u.decision_policy_access,u.incident_access FROM public.users u WHERE u.tenant_id=scope AND u.id=p_id;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.save_tenant_user(text,text,text,text,text,boolean,bigint,text,jsonb,boolean,boolean) FROM PUBLIC;
-- +goose StatementBegin
CREATE FUNCTION public.lock_incident_user(p_id text,p_role text,p_revision bigint)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
 SELECT u.id FROM public.users u JOIN public.tenants t ON t.id=u.tenant_id
 WHERE u.tenant_id=current_setting('starbeacon.tenant_id',true) AND u.id=p_id AND u.active AND t.active
 AND (u.role='admin' OR u.incident_access)
 AND (p_role='' OR u.role=p_role) AND (p_revision=0 OR u.revision=p_revision)
 FOR SHARE OF u,t;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.lock_incident_user(text,text,bigint) FROM PUBLIC;

-- +goose Down
DROP FUNCTION public.lock_incident_user(text,text,bigint);
DROP FUNCTION public.save_tenant_user(text,text,text,text,text,boolean,bigint,text,jsonb,boolean,boolean);
ALTER TABLE users DROP COLUMN incident_access;
