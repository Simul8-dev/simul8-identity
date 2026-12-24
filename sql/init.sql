-- Simul8:Identity schema - the enterprise identity provider
-- (design reference: design/sentin8-simul8-simulators-design.md 2.1 COMM-4,
-- COMM-10, this file is the SQL truth for it).
--
-- Schema `identity`, database `simul8`, role `simul8_identity_service`
-- (bypass_rls: false). Every tenant table carries ENABLE + FORCE ROW LEVEL
-- SECURITY with the platform tenant predicate.

CREATE SCHEMA IF NOT EXISTS identity;

CREATE TABLE IF NOT EXISTS identity.simulators (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    family          text NOT NULL DEFAULT 'identity',
    simulator       text NOT NULL,
    enabled         boolean NOT NULL DEFAULT false,
    active_scenario text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (env_id, simulator)
);

CREATE TABLE IF NOT EXISTS identity.scenarios (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    family          text NOT NULL DEFAULT 'identity',
    simulator       text NOT NULL,
    name            text NOT NULL,
    description     text NOT NULL DEFAULT '',
    script          jsonb NOT NULL DEFAULT '{}',
    active          boolean NOT NULL DEFAULT false,
    activated_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (env_id, simulator, name)
);

CREATE TABLE IF NOT EXISTS identity.runs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    simulator       text NOT NULL,
    scenario        text,
    request         jsonb NOT NULL DEFAULT '{}',
    response        jsonb NOT NULL DEFAULT '{}',
    outcome         text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_identity_runs_env_created
    ON identity.runs (env_id, created_at DESC);

CREATE TABLE IF NOT EXISTS identity.seeds (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    kind            text NOT NULL,
    row             jsonb NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_identity_seeds_env_kind
    ON identity.seeds (env_id, kind);

CREATE TABLE IF NOT EXISTS identity.outbox (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              uuid NOT NULL,
    event_type          text NOT NULL,
    stream_family       text NOT NULL,
    payload             jsonb NOT NULL,
    publisher_id_token  text,
    publisher_subject   text,
    relayed             boolean NOT NULL DEFAULT false,
    relayed_at          timestamptz,
    relay_attempts      int NOT NULL DEFAULT 0,
    next_retry_at       timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_identity_outbox_unrelayed
    ON identity.outbox (created_at) WHERE relayed = false;

CREATE TABLE IF NOT EXISTS identity.audit_journal (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id               uuid NOT NULL,
    action               text NOT NULL,
    target_resource_type text,
    target_resource_id   text,
    actor_user_id        text,
    actor_subject_type   text,
    severity             text NOT NULL DEFAULT 'info',
    correlation_id       text,
    before_state         jsonb,
    after_state          jsonb,
    details              jsonb,
    pushed               boolean NOT NULL DEFAULT false,
    pushed_at            timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_identity_audit_journal_unpushed
    ON identity.audit_journal (created_at) WHERE pushed = false;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['simulators', 'scenarios', 'runs', 'seeds'] LOOP
        EXECUTE format('ALTER TABLE identity.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE identity.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I_dml ON identity.%I', t, t);
        EXECUTE format(
            'CREATE POLICY %I_dml ON identity.%I '
            'USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id()) '
            'WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())',
            t, t);
    END LOOP;
END $$;

ALTER TABLE identity.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON identity.outbox;
CREATE POLICY outbox_select ON identity.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON identity.outbox;
CREATE POLICY outbox_insert ON identity.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON identity.outbox;
CREATE POLICY outbox_update ON identity.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE identity.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON identity.audit_journal;
CREATE POLICY audit_journal_dml ON identity.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION identity.identity_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('identity_outbox_changed', NEW.id::text);
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS identity_outbox_notify ON identity.outbox;
CREATE TRIGGER identity_outbox_notify AFTER INSERT ON identity.outbox
    FOR EACH ROW EXECUTE FUNCTION identity.identity_notify_outbox();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'simul8_identity_service') THEN
        EXECUTE 'ALTER ROLE simul8_identity_service SET search_path = identity, simul8, public';
        EXECUTE 'GRANT USAGE ON SCHEMA identity TO simul8_identity_service';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON '
             || 'identity.simulators, identity.scenarios, identity.runs, identity.seeds, identity.outbox '
             || 'TO simul8_identity_service';
        EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA identity TO simul8_identity_service';
        EXECUTE 'GRANT SELECT, INSERT ON identity.audit_journal TO simul8_identity_service';
        EXECUTE 'GRANT UPDATE (pushed, pushed_at) ON identity.audit_journal TO simul8_identity_service';
    END IF;
END $$;
