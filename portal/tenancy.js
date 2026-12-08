'use strict';

/**
 * Tenancy middleware + workspace and service-provider (platform) APIs.
 *   - attach: resolves the session onto req.auth (or null).
 *   - requireAuth / requireWorkspace / requireOwner: gates.
 *   - requireWorkspace binds req.tenantId (the current workspace) after checking
 *     the user is a member and the workspace is active.
 *   - enterTenant(req, fn): run DB work inside that tenant's RLS scope.
 * The current workspace lives on the session row, never on a header/body.
 */

const db = require('./db');
const auth = require('./auth');

async function attach(req, _res, next) {
  try { req.auth = await auth.getSession(req.cookies && req.cookies[auth.COOKIE]); } catch (_) { req.auth = null; }
  next();
}
function requireAuth(req, res, next) { if (!req.auth) return res.status(401).json({ error: 'Not signed in' }); next(); }
function requireOwner(req, res, next) { if (!req.auth) return res.status(401).json({ error: 'Not signed in' }); if (!req.auth.is_owner) return res.status(403).json({ error: 'Platform owner only' }); next(); }

// First-run setup (creating the GitHub App) is open until a platform owner
// exists — otherwise nobody could ever sign in. Once an owner exists it is
// owner-only, like the rest of the platform panel.
async function requireOwnerOrSetup(req, res, next) {
  if (req.auth && req.auth.is_owner) return next();
  const hasOwner = (await db.q('SELECT 1 FROM platform_owner LIMIT 1')).rowCount > 0;
  if (!hasOwner) return next();
  if (!req.auth) return res.status(401).send('Sign-in is already set up. Please sign in.');
  return res.status(403).send('Platform owner only');
}

async function requireWorkspace(req, res, next) {
  if (!req.auth) return res.status(401).json({ error: 'Not signed in' });
  if (!req.auth.workspace_id) {
    const pend = await db.q("SELECT 1 FROM membership m JOIN workspace w ON w.id=m.workspace_id WHERE m.user_id=$1 AND w.status='pending' LIMIT 1", [req.auth.user_id]);
    return res.status(403).json({ error: 'No active workspace', needsApproval: pend.rowCount > 0 });
  }
  const r = await db.q('SELECT w.status, w.name, w.tier, w.features, m.role FROM workspace w JOIN membership m ON m.workspace_id=w.id AND m.user_id=$2 WHERE w.id=$1', [req.auth.workspace_id, req.auth.user_id]);
  if (!r.rowCount) return res.status(403).json({ error: 'Not a member of this workspace' });
  if (r.rows[0].status !== 'active') return res.status(403).json({ error: 'Workspace ' + r.rows[0].status, needsApproval: r.rows[0].status === 'pending' });
  req.tenantId = req.auth.workspace_id;
  req.workspace = { id: req.tenantId, name: r.rows[0].name, tier: r.rows[0].tier, features: r.rows[0].features, role: r.rows[0].role };
  next();
}

function enterTenant(req, fn) { return db.tenantTx(req.tenantId, fn); }

function userView(req) {
  if (!req.auth) return { authenticated: false };
  return {
    authenticated: true,
    login: req.auth.login,
    name: req.auth.name,
    avatar: req.auth.avatar_url,
    isOwner: req.auth.is_owner,
    workspaceId: req.auth.workspace_id,
  };
}

function mount(app, jsonParser, audit) {
  // Who am I + my workspaces.
  app.get('/api/me', requireAuth, async (req, res) => {
    const ws = await db.q(
      `SELECT w.id, w.name, w.slug, w.status, w.tier, (w.id=$2) AS current, m.role
       FROM membership m JOIN workspace w ON w.id=m.workspace_id WHERE m.user_id=$1 ORDER BY w.created_at`,
      [req.auth.user_id, req.auth.workspace_id]);
    res.json({ ...userView(req), workspaces: ws.rows });
  });

  // Switch current workspace (must be a member + active).
  app.post('/api/workspace/switch', jsonParser, requireAuth, async (req, res) => {
    const id = String((req.body || {}).id || '');
    const r = await db.q("SELECT 1 FROM membership m JOIN workspace w ON w.id=m.workspace_id WHERE m.user_id=$1 AND w.id=$2 AND w.status='active'", [req.auth.user_id, id]);
    if (!r.rowCount) return res.status(403).json({ error: 'Not an active workspace you belong to' });
    await db.q('UPDATE session SET workspace_id=$1 WHERE token=$2', [id, req.auth.token]);
    res.json({ ok: true });
  });

  // Current workspace settings (members see; owner/admin edit name).
  app.get('/api/workspace', requireWorkspace, async (req, res) => {
    const w = (await db.q('SELECT id, name, slug, tier, status, features, limits, created_at FROM workspace WHERE id=$1', [req.tenantId])).rows[0];
    const members = (await db.q('SELECT u.login, u.name, u.avatar_url, m.role FROM membership m JOIN app_user u ON u.id=m.user_id WHERE m.workspace_id=$1 ORDER BY (m.role=\'owner\') DESC, u.login', [req.tenantId])).rows;
    res.json({ ...w, role: req.workspace.role, members });
  });
  app.post('/api/workspace', jsonParser, requireWorkspace, async (req, res) => {
    if (!['owner', 'admin'].includes(req.workspace.role)) return res.status(403).json({ error: 'owner/admin only' });
    const name = String((req.body || {}).name || '').trim().slice(0, 80);
    if (name) await db.q('UPDATE workspace SET name=$1 WHERE id=$2', [name, req.tenantId]);
    res.json({ ok: true });
  });

  // ---- GitHub App one-click creation (platform owner) ----
  // Renders a self-submitting form that POSTs an app manifest to GitHub; GitHub
  // creates the app under the owner's account and redirects back with ?code.
  app.get('/trendai/github/manifest', requireOwnerOrSetup, async (req, res) => {
    const state = auth.token(16);
    await db.q('INSERT INTO oauth_state(state, redirect) VALUES($1,$2)', [state, '/trendai']);
    const manifest = auth.buildManifest(auth.baseUrlFor(req));
    const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html><html><head><meta charset="utf-8"><title>Creating GitHub App…</title></head>
      <body style="font-family:Inter,system-ui,sans-serif;background:#f6f8fb;color:#141a24;display:flex;min-height:100vh;align-items:center;justify-content:center">
      <form id="f" action="https://github.com/settings/apps/new?state=${esc(state)}" method="post">
        <input type="hidden" name="manifest" value='${esc(JSON.stringify(manifest))}'>
        <p>Redirecting you to GitHub to create the app… <button type="submit">Continue</button></p>
      </form>
      <script>document.getElementById('f').submit();</script></body></html>`);
  });

  app.get('/auth/github/setup/callback', requireOwnerOrSetup, async (req, res) => {
    const { code, state } = req.query;
    const back = (req.auth && req.auth.is_owner) ? '/trendai' : '/signin';
    if (!code || !state) return res.redirect(back + '?github=missing');
    const st = await db.q('DELETE FROM oauth_state WHERE state=$1 RETURNING redirect', [state]);
    if (!st.rowCount) return res.redirect(back + '?github=state');
    const conv = await auth.httpsJson('POST', `https://api.github.com/app-manifests/${encodeURIComponent(code)}/conversions`, {});
    if (!conv.json || !conv.json.client_id) return res.redirect(back + '?github=convert');
    await auth.storeGithubApp(conv.json);
    await db.q('INSERT INTO platform_audit(actor, action, detail) VALUES($1,$2,$3)', [req.auth ? req.auth.login : 'setup', 'github-app:created', conv.json.slug || '']);
    // First run: the app now exists but nobody is signed in yet — send them to
    // sign in (the first sign-in becomes the platform owner).
    res.redirect(back + '?github=ok');
  });

  // ---- service-provider (platform owner) panel ----
  app.get('/api/platform/overview', requireOwner, async (_req, res) => {
    const tenants = (await db.q(
      `SELECT w.id, w.name, w.slug, w.status, w.tier, w.created_at, w.approved_at,
              o.login AS owner_login,
              (SELECT count(*)::int FROM membership m WHERE m.workspace_id=w.id) AS members
       FROM workspace w JOIN app_user o ON o.id=w.owner_user_id ORDER BY (w.status='pending') DESC, w.created_at DESC`)).rows;
    const dbs = db.status();
    const gh = await db.getSetting('github_app');
    res.json({ tenants, rls: dbs, github: { configured: await auth.configured(), name: gh && gh.value && gh.value.name, slug: gh && gh.value && gh.value.slug } });
  });
  app.post('/api/platform/tenant/:id/:action', jsonParser, requireOwner, async (req, res) => {
    const { id, action } = req.params;
    const body = req.body || {};
    if (action === 'approve') await db.q("UPDATE workspace SET status='active', approved_at=now() WHERE id=$1", [id]);
    else if (action === 'suspend') await db.q("UPDATE workspace SET status='suspended' WHERE id=$1", [id]);
    else if (action === 'activate') await db.q("UPDATE workspace SET status='active' WHERE id=$1", [id]);
    else if (action === 'tier') await db.q('UPDATE workspace SET tier=$1 WHERE id=$2', [body.tier === 'paid' ? 'paid' : 'free', id]);
    else if (action === 'features') await db.q('UPDATE workspace SET features = features || $1::jsonb WHERE id=$2', [JSON.stringify(body.features || {}), id]);
    else return res.status(400).json({ error: 'unknown action' });
    if (audit) audit(req.auth.login, 'tenant:' + action, id);
    await db.q('INSERT INTO platform_audit(actor, action, detail) VALUES($1,$2,$3)', [req.auth.login, 'tenant:' + action, id]);
    res.json({ ok: true });
  });
}

module.exports = { attach, requireAuth, requireOwner, requireWorkspace, enterTenant, userView, mount };
