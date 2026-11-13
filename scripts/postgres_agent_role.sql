\set ON_ERROR_STOP on
\prompt -s agent_password 'Password for the dedicated ContextLatch agent login: '
SELECT length(:'agent_password') >= 24 AS agent_password_ok \gset
\if :agent_password_ok
\else
  \echo 'Use a unique generated password with at least 24 characters.'
  \quit 2
\endif

-- Run while connected to the ContextLatch database as its schema owner/migrator.
-- The role can execute this package's bounded routines, but cannot read or write
-- application tables directly. Functions are SECURITY DEFINER with fixed paths.
SELECT format('CREATE ROLE contextlatch_agent LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'agent_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'contextlatch_agent')
\gexec
SELECT format('ALTER ROLE contextlatch_agent PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'agent_password')
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO contextlatch_agent', current_database())
\gexec
REVOKE CREATE ON SCHEMA public FROM contextlatch_agent;

CREATE SCHEMA IF NOT EXISTS contextlatch_agent AUTHORIZATION CURRENT_USER;
REVOKE ALL ON SCHEMA contextlatch_agent FROM PUBLIC;
GRANT USAGE ON SCHEMA contextlatch_agent TO contextlatch_agent;

CREATE TABLE IF NOT EXISTS public.cl_agent_approval_tickets (
  action_id text PRIMARY KEY, tenant_id text NOT NULL, account text NOT NULL,
  approved_at double precision NOT NULL, expires_at double precision NOT NULL,
  consumed_at double precision
);
REVOKE ALL ON public.cl_agent_approval_tickets FROM PUBLIC, contextlatch_agent;

CREATE OR REPLACE FUNCTION contextlatch_agent.consume_approval(p_action_id text, p_tenant text, p_account text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE n integer;
BEGIN
  UPDATE public.cl_agent_approval_tickets SET consumed_at=extract(epoch FROM clock_timestamp())
   WHERE action_id=p_action_id AND tenant_id=p_tenant AND account=p_account
     AND consumed_at IS NULL AND expires_at>extract(epoch FROM clock_timestamp())
     AND approved_at>extract(epoch FROM clock_timestamp())-120;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION 'fresh human approval required'; END IF;
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION contextlatch_agent.recent_events(p_cutoff double precision, p_tenant text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT COALESCE(jsonb_agg(q.event ORDER BY q.event_id), '[]'::jsonb)
  FROM (
    SELECT e.event_id, jsonb_build_object(
      'account', s.account, 'tenant_id', s.tenant_id, 'event_id', e.event_id,
      'created_at', e.created_at, 'event_type', e.event_type, 'decision', e.decision,
      'detail', jsonb_build_object(
        'changes', COALESCE(e.detail->'changes','[]'::jsonb),
        'reason_codes', COALESCE(e.detail->'reason_codes','[]'::jsonb)
      )
    ) AS event
    FROM public.cl_events e
    JOIN public.cl_sessions s ON s.sid_hash=e.sid_hash AND s.tenant_id=e.tenant_id
    WHERE e.created_at >= p_cutoff
      AND e.decision IN ('STEP_UP','RESTRICT','REVOKE')
      AND (p_tenant IS NULL OR s.tenant_id=p_tenant)
      AND lower(s.account) NOT IN ('admin','root','owner')
    ORDER BY e.event_id DESC LIMIT 5000
  ) q
$$;

CREATE OR REPLACE FUNCTION contextlatch_agent.revoke_other_sessions(p_action_id text, p_tenant text, p_account text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE n integer;
BEGIN
  PERFORM contextlatch_agent.consume_approval(p_action_id,p_tenant,p_account);
  IF lower(p_account) IN ('admin','root','owner') THEN RAISE EXCEPTION 'protected account'; END IF;
  SELECT count(*) INTO n FROM public.cl_sessions
   WHERE tenant_id=p_tenant AND account=p_account AND revoked=0;
  IF n > 3 THEN RAISE EXCEPTION 'revocation blast radius exceeds limit'; END IF;
  UPDATE public.cl_sessions SET revoked=1
   WHERE tenant_id=p_tenant AND account=p_account AND revoked=0;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN jsonb_build_object('revoked_count', n, 'irreversible', true);
END $$;

CREATE OR REPLACE FUNCTION contextlatch_agent.require_reauth(p_tenant text, p_account text, p_action_id text, p_mode text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE prior jsonb;
BEGIN
  IF p_mode='supervised' THEN PERFORM contextlatch_agent.consume_approval(p_action_id,p_tenant,p_account);
  ELSIF p_mode<>'autonomous' THEN RAISE EXCEPTION 'invalid action mode'; END IF;
  IF lower(p_account) IN ('admin','root','owner') THEN RAISE EXCEPTION 'protected account'; END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object('sid_hash',sid_hash,'value',step_up_pending)), '[]'::jsonb)
    INTO prior FROM public.cl_sessions
   WHERE tenant_id=p_tenant AND account=p_account AND revoked=0;
  IF jsonb_array_length(prior) > 3 THEN RAISE EXCEPTION 'reauth blast radius exceeds limit'; END IF;
  UPDATE public.cl_sessions SET step_up_pending=1,agent_reauth_action_id=p_action_id
   WHERE tenant_id=p_tenant AND account=p_account AND revoked=0;
  RETURN jsonb_build_object('prior_step_up', prior);
END $$;

CREATE OR REPLACE FUNCTION contextlatch_agent.undo_reauth(p_tenant text, p_account text, p_action_id text, p_prior jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  IF lower(p_account) IN ('admin','root','owner') THEN RAISE EXCEPTION 'protected account'; END IF;
  UPDATE public.cl_sessions s SET step_up_pending=(x.value)::integer,agent_reauth_action_id=NULL
    FROM jsonb_to_recordset(p_prior) AS x(sid_hash text, value integer)
   WHERE s.sid_hash=x.sid_hash AND s.tenant_id=p_tenant AND s.account=p_account AND s.revoked=0 AND s.agent_reauth_action_id=p_action_id;
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION contextlatch_agent.apply_temporary_policy(
  p_action_id text, p_tenant text, p_account text, p_allow double precision, p_step double precision,
  p_weights text, p_previous text, p_expires double precision)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE current_policy public.cl_tenant_policies%ROWTYPE; proposed jsonb; existing jsonb;
BEGIN
  PERFORM contextlatch_agent.consume_approval(p_action_id,p_tenant,p_account);
  SELECT * INTO current_policy FROM public.cl_tenant_policies WHERE tenant_id=p_tenant;
  IF NOT FOUND THEN RAISE EXCEPTION 'tenant policy missing'; END IF;
  proposed := p_weights::jsonb; existing := current_policy.weights::jsonb;
  IF jsonb_typeof(proposed)<>'object' OR proposed<>existing OR
     abs((SELECT sum(value::text::double precision) FROM jsonb_each(proposed))-1.0)>0.000001 OR
     EXISTS(SELECT 1 FROM jsonb_each(proposed) x WHERE x.value::text::double precision<0) THEN
    RAISE EXCEPTION 'policy weights must match configured signal set, be nonnegative, and sum to one';
  END IF;
  IF p_allow >= current_policy.allow_below OR p_step >= current_policy.step_up_below THEN
    RAISE EXCEPTION 'temporary agent policy may only tighten thresholds';
  END IF;
  IF p_allow < 0 OR p_step > 0.70 OR p_allow > 0.30 OR p_allow >= p_step OR p_expires <= extract(epoch FROM clock_timestamp()) THEN
    RAISE EXCEPTION 'policy bounds or expiry invalid';
  END IF;
  INSERT INTO public.cl_agent_policy_overrides(action_id,tenant_id,allow_below,step_up_below,weights,previous_policy,applied_at,expires_at)
  VALUES(p_action_id,p_tenant,p_allow,p_step,p_weights,p_previous,extract(epoch FROM clock_timestamp()),p_expires);
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION contextlatch_agent.expire_policy(p_action_id text, p_now double precision)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE n integer;
BEGIN
  UPDATE public.cl_agent_policy_overrides SET expires_at=p_now
   WHERE action_id=p_action_id AND expires_at>p_now;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $$;

CREATE TABLE IF NOT EXISTS public.cl_agent_audit (
  agent_audit_id bigserial PRIMARY KEY,
  action_id text NOT NULL,
  at double precision NOT NULL,
  event_type text NOT NULL,
  mode text NOT NULL,
  provider text NOT NULL,
  provider_version text NOT NULL,
  payload jsonb NOT NULL
);
CREATE OR REPLACE FUNCTION contextlatch_agent.reject_agent_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  RAISE EXCEPTION 'ContextLatch agent audit is append-only';
END $$;
DROP TRIGGER IF EXISTS cl_agent_audit_immutable ON public.cl_agent_audit;
CREATE TRIGGER cl_agent_audit_immutable BEFORE UPDATE OR DELETE ON public.cl_agent_audit
FOR EACH ROW EXECUTE FUNCTION contextlatch_agent.reject_agent_audit_mutation();

CREATE OR REPLACE FUNCTION contextlatch_agent.append_audit(
  p_action_id text, p_at double precision, p_event_type text, p_mode text,
  p_provider text, p_version text, p_payload jsonb)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  INSERT INTO public.cl_agent_audit(action_id,at,event_type,mode,provider,provider_version,payload)
  VALUES(p_action_id,p_at,p_event_type,p_mode,p_provider,p_version,p_payload)
  RETURNING true
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM contextlatch_agent;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM contextlatch_agent;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA contextlatch_agent FROM PUBLIC;
GRANT EXECUTE ON FUNCTION contextlatch_agent.recent_events(double precision,text) TO contextlatch_agent;
GRANT EXECUTE ON FUNCTION contextlatch_agent.revoke_other_sessions(text,text,text) TO contextlatch_agent;
GRANT EXECUTE ON FUNCTION contextlatch_agent.require_reauth(text,text,text,text) TO contextlatch_agent;
GRANT EXECUTE ON FUNCTION contextlatch_agent.undo_reauth(text,text,text,jsonb) TO contextlatch_agent;
GRANT EXECUTE ON FUNCTION contextlatch_agent.apply_temporary_policy(text,text,text,double precision,double precision,text,text,double precision) TO contextlatch_agent;
GRANT EXECUTE ON FUNCTION contextlatch_agent.expire_policy(text,double precision) TO contextlatch_agent;
GRANT EXECUTE ON FUNCTION contextlatch_agent.append_audit(text,double precision,text,text,text,text,jsonb) TO contextlatch_agent;

-- Verify the role cannot read sensitive or operational tables directly.
SELECT table_name, has_table_privilege('contextlatch_agent', 'public.'||table_name, 'SELECT') AS can_select,
       has_table_privilege('contextlatch_agent', 'public.'||table_name, 'INSERT,UPDATE,DELETE') AS can_write
FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'cl_%'
ORDER BY table_name;
