'use strict';

/**
 * Per-workspace Connections, stored encrypted in Postgres (one row per tenant in
 * `workspace_connection`, under forced RLS) instead of a single shared file.
 *
 * Each workspace keeps its own Vision One keys and LLM endpoints. The value is
 * encrypted with the platform secret (secrets.js, AES-256-GCM) before it ever
 * reaches the database, so a casual read of the table shows ciphertext only, and
 * RLS keeps one tenant's row unreadable from another tenant's scope.
 *
 * The shape and all validation/masking logic are shared with the single-file
 * ConnectionStore via connections.js (defaults / applyUpdate / maskData /
 * resolve), so the UI and the Syncer treat both the same way.
 */

const db = require('./db');
const secrets = require('./secrets');
const { defaults, merge, applyUpdate, maskData, normalizeLlm } = require('./connections');

const KEY_SOURCE = 'platform secret · encrypted in database';

class TenantConnectionStore {
  constructor(tenantId) {
    this.tenantId = tenantId;
    this.keySource = KEY_SOURCE;
    this.data = defaults();
  }

  /** Load this workspace's connections from the DB (RLS-scoped). */
  async load() {
    await db.tenantTx(this.tenantId, async (c) => {
      const r = await c.query('SELECT enc FROM workspace_connection WHERE tenant_id=$1', [this.tenantId]);
      if (r.rowCount && r.rows[0].enc) {
        const plain = secrets.dec(r.rows[0].enc);
        if (plain) {
          try { this.data = normalizeLlm(merge(defaults(), JSON.parse(plain))); } catch (_) { this.data = defaults(); }
        }
      }
    });
    return this;
  }

  /** Persist the current data, encrypted, for this workspace (RLS-scoped). */
  async save() {
    const enc = secrets.enc(JSON.stringify(this.data));
    await db.tenantTx(this.tenantId, async (c) => {
      await c.query(
        `INSERT INTO workspace_connection(tenant_id, enc, updated_at) VALUES($1,$2, now())
         ON CONFLICT(tenant_id) DO UPDATE SET enc=EXCLUDED.enc, updated_at=now()`,
        [this.tenantId, enc]);
    });
    return this;
  }

  masked() { return maskData(this.data, this.keySource); }

  /** Validate + apply a partial update in memory (caller awaits save()). */
  update(p) { applyUpdate(this.data, p); }
}

/** Convenience: load a workspace's store in one call. */
async function loadTenantStore(tenantId) { return new TenantConnectionStore(tenantId).load(); }

module.exports = { TenantConnectionStore, loadTenantStore };
