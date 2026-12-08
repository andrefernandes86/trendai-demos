'use strict';

/**
 * Database layer for the multi-tenant Holodeck (modelled on QubitDefense).
 *
 * Three isolation layers:
 *   1. Credential — the session carries the user; the current workspace is a
 *      server-side field on the session row. Nothing reads a tenant from a
 *      header, query or body.
 *   2. Application — every tenant-owned query runs inside `tenantTx(tid, …)`,
 *      which sets `app.tenant_id` (SET LOCAL) for the transaction; platform
 *      code uses `platformTx` which sets `app.cross_tenant = 'on'`.
 *   3. Database — Postgres row-level security, ENABLED and FORCED on every
 *      tenant table, policy `tenant_id = app.tenant_id OR app.cross_tenant='on'`.
 *
 * The app connects as a NOSUPERUSER / NOBYPASSRLS login (DATABASE_URL). At
 * startup, if DATABASE_ADMIN_URL is set, a one-off owner connection creates the
 * schema, applies the policies and creates/updates the app role + grants. If it
 * is not set, the schema work runs on the app connection and RLS is reported
 * inactive (dev only).
 */

const { Pool } = require('pg');

const GLOBAL_TABLES = ['app_user', 'workspace', 'membership', 'session', 'platform_owner', 'oauth_state', 'platform_audit', 'platform_setting'];
// Tenant-owned tables get tenant_id + forced RLS.
const TENANT_TABLES = ['workspace_connection', 'saved_demo', 'integration', 'runner', 'runner_job', 'activity_event', 'attack_run', 'lab_deployment', 'campaign_run', 'lab_host', 'lab_job'];

const DDL = `
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS app_user (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  github_id bigint UNIQUE NOT NULL,
  login text NOT NULL,
  name text,
  email text,
  avatar_url text,
  status text NOT NULL DEFAULT 'active',          -- active | disabled
  created_at timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz
);

CREATE TABLE IF NOT EXISTS workspace (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  slug text UNIQUE NOT NULL,
  tier text NOT NULL DEFAULT 'free',              -- free | paid
  status text NOT NULL DEFAULT 'pending',         -- pending | active | suspended
  owner_user_id uuid NOT NULL REFERENCES app_user(id),
  features jsonb NOT NULL DEFAULT '{}'::jsonb,
  limits jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  approved_at timestamptz
);

CREATE TABLE IF NOT EXISTS membership (
  user_id uuid NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  role text NOT NULL DEFAULT 'member',            -- owner | admin | member
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, workspace_id)
);

CREATE TABLE IF NOT EXISTS session (
  token text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
  workspace_id uuid REFERENCES workspace(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  ip text
);
CREATE INDEX IF NOT EXISTS session_user_idx ON session(user_id);

CREATE TABLE IF NOT EXISTS platform_owner (
  github_id bigint PRIMARY KEY,
  user_id uuid REFERENCES app_user(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS oauth_state (
  state text PRIMARY KEY,
  redirect text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS platform_audit (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  actor text,
  action text NOT NULL,
  detail text,
  at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS platform_setting (
  key text PRIMARY KEY,
  value jsonb,
  enc bytea,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- ---- tenant-owned ----
CREATE TABLE IF NOT EXISTS workspace_connection (
  tenant_id uuid PRIMARY KEY REFERENCES workspace(id) ON DELETE CASCADE,
  enc bytea NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS saved_demo (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  name text NOT NULL,
  answers jsonb NOT NULL,
  story_ids jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS integration (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  kind text NOT NULL,                             -- aws | proxmox
  data_enc bytea NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, kind)
);

CREATE TABLE IF NOT EXISTS runner (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  name text NOT NULL,
  enroll_hash text,
  token_hash text,
  status text NOT NULL DEFAULT 'pending',         -- pending | online | offline
  capabilities jsonb NOT NULL DEFAULT '{}'::jsonb,
  last_seen timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS runner_job (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  runner_id uuid NOT NULL,
  kind text NOT NULL,                             -- command | cft | proxmox
  target text,
  spec jsonb NOT NULL,
  status text NOT NULL DEFAULT 'queued',          -- queued | running | done | error | cancelled
  requested_by uuid,
  result jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS runner_job_status_idx ON runner_job(tenant_id, status);

CREATE TABLE IF NOT EXISTS activity_event (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  ts timestamptz NOT NULL DEFAULT now(),
  tool text,
  kind text,
  event text,
  detail text,
  source text,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS activity_ts_idx ON activity_event(tenant_id, ts DESC);

-- An attack launched from the console, and how Vision One confirmed it.
CREATE TABLE IF NOT EXISTS attack_run (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  seq bigserial,
  scenario text NOT NULL,
  target jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'running',         -- running | done | error
  verdict text,                                    -- confirmed | unverified | failed
  blocked boolean NOT NULL DEFAULT false,
  steps jsonb NOT NULL DEFAULT '[]'::jsonb,
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  requested_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS attack_run_ts_idx ON attack_run(tenant_id, created_at DESC);
ALTER TABLE attack_run ADD COLUMN IF NOT EXISTS campaign_id uuid;

-- A unified demo: one playbook run as an ordered set of attack runs.
CREATE TABLE IF NOT EXISTS campaign_run (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  seq bigserial,
  playbook text NOT NULL,
  status text NOT NULL DEFAULT 'running',          -- running | done
  stages jsonb NOT NULL DEFAULT '[]'::jsonb,
  deployment_id uuid,
  requested_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  PRIMARY KEY (tenant_id, id)
);
-- A machine the console manages over SSH (an existing VM by IP, or one it
-- created on Proxmox / AWS). Secrets are encrypted before they get here.
CREATE TABLE IF NOT EXISTS lab_host (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  name text NOT NULL,
  address text NOT NULL,
  port int NOT NULL DEFAULT 22,
  username text NOT NULL,
  auth_kind text NOT NULL DEFAULT 'key',          -- key (the console's key) | password
  secret_enc bytea,
  provider text NOT NULL DEFAULT 'ssh',           -- ssh | proxmox
  deployment_id uuid,
  facts jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'new',             -- new | reachable | unreachable
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

-- One button press on a lab host: an allowlisted action and its transcript.
CREATE TABLE IF NOT EXISTS lab_job (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  host_id uuid NOT NULL,
  action text NOT NULL,
  status text NOT NULL DEFAULT 'running',         -- running | done | error
  steps jsonb NOT NULL DEFAULT '[]'::jsonb,
  requested_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS lab_job_host_idx ON lab_job(tenant_id, host_id, created_at DESC);

-- At most one running unified demo per workspace, enforced atomically.
CREATE UNIQUE INDEX IF NOT EXISTS campaign_one_running ON campaign_run(tenant_id) WHERE status = 'running';

-- Demo infrastructure Holodeck deployed into the workspace's AWS / Proxmox.
CREATE TABLE IF NOT EXISTS lab_deployment (
  tenant_id uuid NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  provider text NOT NULL,                          -- aws | proxmox
  template text NOT NULL,
  name text NOT NULL,
  params jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'creating',         -- creating | ready | failed | deleting | deleted
  external_id text,
  outputs jsonb NOT NULL DEFAULT '{}'::jsonb,
  message text,
  requested_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
`;

function rlsSql(table) {
  return `
    ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ${table} FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation ON ${table};
    CREATE POLICY tenant_isolation ON ${table}
      USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid OR current_setting('app.cross_tenant', true) = 'on')
      WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid OR current_setting('app.cross_tenant', true) = 'on');`;
}

let pool = null;
let rlsActive = false;
let rlsReason = '';

function parseRole(url) {
  try { const u = new URL(url); return { user: decodeURIComponent(u.username), pass: decodeURIComponent(u.password) }; } catch (_) { return null; }
}

async function bootstrap() {
  const appUrl = process.env.DATABASE_URL;
  const adminUrl = process.env.DATABASE_ADMIN_URL;
  if (!appUrl) throw new Error('DATABASE_URL is required');

  if (adminUrl) {
    const admin = new Pool({ connectionString: adminUrl, max: 2 });
    try {
      await admin.query(DDL);
      for (const t of TENANT_TABLES) await admin.query(rlsSql(t));
      // Create / update the app login role (NOSUPERUSER, NOBYPASSRLS).
      const role = parseRole(appUrl);
      if (role && role.user) {
        const exists = (await admin.query('SELECT 1 FROM pg_roles WHERE rolname=$1', [role.user])).rowCount > 0;
        const lit = "'" + String(role.pass).replace(/'/g, "''") + "'";
        if (!exists) await admin.query(`CREATE ROLE "${role.user}" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD ${lit}`);
        else await admin.query(`ALTER ROLE "${role.user}" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD ${lit}`);
        await admin.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "${role.user}"`);
        await admin.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "${role.user}"`);
        await admin.query(`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "${role.user}"`);
      }
      rlsActive = true;
    } finally {
      await admin.end();
    }
  } else {
    pool = new Pool({ connectionString: appUrl, max: 8 });
    await pool.query(DDL);
    try { for (const t of TENANT_TABLES) await pool.query(rlsSql(t)); } catch (e) { rlsReason = 'could not apply RLS: ' + e.message; }
    rlsActive = false;
    rlsReason = rlsReason || 'DATABASE_ADMIN_URL not set — RLS not enforced (dev only)';
    console.warn('[db] ' + rlsReason);
    await verifyRls();
    return;
  }

  pool = new Pool({ connectionString: appUrl, max: 8 });
  await verifyRls();
}

async function verifyRls() {
  // Confirm the app role cannot bypass RLS and RLS is forced.
  try {
    const r = await pool.query("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user");
    const row = r.rows[0] || {};
    if (row.rolsuper || row.rolbypassrls) { rlsActive = false; rlsReason = 'app role is superuser or BYPASSRLS — isolation NOT enforced'; console.warn('[db] ' + rlsReason); }
  } catch (_) { /* ignore */ }
}

// ---- query helpers ----
function q(text, params) { return pool.query(text, params); }

async function tx(fn) {
  const c = await pool.connect();
  try { await c.query('BEGIN'); const r = await fn(c); await c.query('COMMIT'); return r; }
  catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; }
  finally { c.release(); }
}

/** Run fn inside a transaction scoped to one tenant (RLS bound). */
async function tenantTx(tenantId, fn) {
  if (!tenantId) throw new Error('tenantTx requires a tenant id');
  return tx(async (c) => {
    await c.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    return fn(c);
  });
}

/** Run fn with cross-tenant access (platform/service-provider code only). */
async function platformTx(fn) {
  return tx(async (c) => {
    await c.query("SELECT set_config('app.cross_tenant', 'on', true)", []);
    return fn(c);
  });
}

// ---- platform settings (global key/value; `enc` holds an encrypted secret) ----
async function getSetting(key) {
  const r = await q('SELECT value, enc FROM platform_setting WHERE key=$1', [key]);
  return r.rowCount ? { value: r.rows[0].value, enc: r.rows[0].enc } : null;
}
async function setSetting(key, value, enc) {
  await q(`INSERT INTO platform_setting(key, value, enc, updated_at) VALUES($1,$2,$3, now())
           ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, enc=EXCLUDED.enc, updated_at=now()`,
    [key, value == null ? null : JSON.stringify(value), enc || null]);
}

function status() { return { rlsActive, reason: rlsReason, tenantTables: TENANT_TABLES.length }; }
async function close() { if (pool) await pool.end(); }

module.exports = { bootstrap, q, tx, tenantTx, platformTx, getSetting, setSetting, status, close, GLOBAL_TABLES, TENANT_TABLES };
