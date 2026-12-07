'use strict';

/**
 * Authentication for the multi-tenant Demo Center.
 *
 * Sign-in is GitHub OAuth only (modelled on QubitDefense / Vantyr): no local
 * passwords. The first person to sign in becomes the platform owner and their
 * workspace is active; everyone else gets their own workspace in `pending`
 * until the platform owner approves it. A loopback-only dev login exists for
 * local testing (DEV_LOGIN=1).
 *
 * Sessions are server-side rows (token in an httpOnly cookie). The current
 * workspace is a field on the session; nothing reads a tenant from the client.
 */

const crypto = require('crypto');
const https = require('https');
const db = require('./db');
const secrets = require('./secrets');

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const COOKIE = 'sid';

function slugify(s) { return String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'workspace'; }
function token(n = 24) { return crypto.randomBytes(n).toString('hex'); }

function httpsJson(method, url, { headers = {}, body } = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const data = body == null ? null : (typeof body === 'string' ? body : JSON.stringify(body));
    const req = https.request(u, { method, timeout: 12000, headers: { 'User-Agent': 'trendai-demo-center', Accept: 'application/json', ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}), ...headers } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => { const t = Buffer.concat(chunks).toString('utf8'); let j = null; try { j = JSON.parse(t); } catch (_) {} resolve({ status: res.statusCode, json: j, text: t }); });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => resolve({ status: 0, error: e.message }));
    if (data) req.write(data);
    req.end();
  });
}

function cfg() {
  return {
    baseUrl: (process.env.PUBLIC_BASE_URL || '').replace(/\/$/, ''),
    devLogin: process.env.DEV_LOGIN === '1',
    autoApprove: process.env.AUTO_APPROVE_WORKSPACES === '1',
  };
}
function baseUrlFor(req) { return cfg().baseUrl || `${req.protocol}://${req.get('host')}`; }

/** GitHub App / OAuth credentials: from the DB (created via the manifest flow) or env. */
async function githubCreds() {
  const s = await db.getSetting('github_app');
  if (s && s.value && s.value.client_id && s.enc) {
    return { clientId: s.value.client_id, clientSecret: secrets.dec(s.enc), slug: s.value.slug, name: s.value.name, source: 'db' };
  }
  if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {
    return { clientId: process.env.GITHUB_CLIENT_ID, clientSecret: process.env.GITHUB_CLIENT_SECRET, source: 'env' };
  }
  return { clientId: '', clientSecret: '', source: 'none' };
}
async function configured() { const c = await githubCreds(); return !!(c.clientId && c.clientSecret); }

/** GitHub App manifest for one-click creation (POST to github.com/settings/apps/new). */
function buildManifest(baseUrl) {
  return {
    name: 'TrendAI Demo Center',
    url: baseUrl,
    redirect_url: baseUrl + '/auth/github/setup/callback',
    callback_urls: [baseUrl + '/auth/github/callback'],
    public: false,
    default_permissions: { emails: 'read' },
    default_events: [],
  };
}

/** Store the credentials returned by GitHub's app-manifest conversion. */
async function storeGithubApp(conv) {
  await db.setSetting('github_app',
    { client_id: conv.client_id, slug: conv.slug, name: conv.name, app_id: conv.id, html_url: conv.html_url },
    secrets.enc(conv.client_secret || ''));
}

// ---- user + workspace provisioning ----

async function upsertUserAndWorkspace({ githubId, login, name, email, avatarUrl }) {
  // First sign-in overall -> platform owner.
  const firstUser = (await db.q('SELECT count(*)::int n FROM app_user')).rows[0].n === 0;
  const u = (await db.q(
    `INSERT INTO app_user(github_id, login, name, email, avatar_url, last_login_at)
     VALUES($1,$2,$3,$4,$5, now())
     ON CONFLICT(github_id) DO UPDATE SET login=EXCLUDED.login, name=EXCLUDED.name, email=EXCLUDED.email, avatar_url=EXCLUDED.avatar_url, last_login_at=now()
     RETURNING id`, [githubId, login, name || null, email || null, avatarUrl || null])).rows[0].id;

  let isOwner = false;
  const ownerRow = await db.q('SELECT github_id FROM platform_owner LIMIT 1');
  if (ownerRow.rowCount === 0 && (firstUser || cfg().devLogin)) {
    await db.q('INSERT INTO platform_owner(github_id, user_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [githubId, u]);
    isOwner = true;
  } else if (ownerRow.rowCount && String(ownerRow.rows[0].github_id) === String(githubId)) {
    isOwner = true;
  }

  // Ensure the user has at least one workspace (their own).
  const mem = await db.q('SELECT workspace_id FROM membership WHERE user_id=$1', [u]);
  if (mem.rowCount === 0) {
    const approve = isOwner || cfg().autoApprove;
    const slug = await uniqueSlug(slugify(login));
    const w = (await db.q(
      `INSERT INTO workspace(name, slug, owner_user_id, status, approved_at, limits, features)
       VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
      [login + "'s workspace", slug, u, approve ? 'active' : 'pending', approve ? new Date() : null, JSON.stringify(FREE_LIMITS), JSON.stringify(DEFAULT_FEATURES)])).rows[0].id;
    await db.q("INSERT INTO membership(user_id, workspace_id, role) VALUES($1,$2,'owner')", [u, w]);
  }
  return { userId: u, isOwner };
}

async function uniqueSlug(base) {
  let s = base; let i = 1;
  while ((await db.q('SELECT 1 FROM workspace WHERE slug=$1', [s])).rowCount) { s = base + '-' + (++i); }
  return s;
}

const FREE_LIMITS = { maxRunners: 1, maxSavedDemos: 20 };
const DEFAULT_FEATURES = { aws: true, proxmox: true, runner: true };

// Current workspace for a user = first active membership (owner first), else any.
async function pickWorkspace(userId) {
  const r = await db.q(
    `SELECT w.id FROM membership m JOIN workspace w ON w.id=m.workspace_id
     WHERE m.user_id=$1 AND w.status='active'
     ORDER BY (m.role='owner') DESC, w.created_at ASC LIMIT 1`, [userId]);
  return r.rowCount ? r.rows[0].id : null;
}

async function createSession(userId, ip) {
  const t = token();
  const wsId = await pickWorkspace(userId);
  await db.q('INSERT INTO session(token, user_id, workspace_id, expires_at, ip) VALUES($1,$2,$3,$4,$5)',
    [t, userId, wsId, new Date(Date.now() + SESSION_TTL_MS), ip || null]);
  return t;
}

async function getSession(tok) {
  if (!tok) return null;
  const r = await db.q(
    `SELECT s.token, s.user_id, s.workspace_id, s.expires_at,
            u.github_id, u.login, u.name, u.avatar_url, u.status AS user_status,
            (po.github_id IS NOT NULL) AS is_owner
     FROM session s JOIN app_user u ON u.id=s.user_id
     LEFT JOIN platform_owner po ON po.github_id=u.github_id
     WHERE s.token=$1`, [tok]);
  if (!r.rowCount) return null;
  const s = r.rows[0];
  if (new Date(s.expires_at) < new Date() || s.user_status !== 'active') { await db.q('DELETE FROM session WHERE token=$1', [tok]); return null; }
  // Lazily bind a workspace that has since become active (e.g. a pending user
  // just got approved) so their existing session leaves the pending screen
  // without needing to sign in again.
  if (!s.workspace_id) {
    const wsId = await pickWorkspace(s.user_id);
    if (wsId) { await db.q('UPDATE session SET workspace_id=$1 WHERE token=$2', [wsId, tok]); s.workspace_id = wsId; }
  }
  return s;
}

async function destroySession(tok) { if (tok) await db.q('DELETE FROM session WHERE token=$1', [tok]); }

// ---- express wiring ----
function mount(app, jsonParser) {
  const c = cfg();

  app.get('/api/auth/config', async (_req, res) => {
    const gh = await configured();
    const ownerExists = (await db.q('SELECT 1 FROM platform_owner LIMIT 1')).rowCount > 0;
    res.json({ github: gh, devLogin: c.devLogin, ownerExists, needsSetup: !gh && !ownerExists });
  });

  app.get('/auth/github', async (req, res) => {
    const creds = await githubCreds();
    if (!creds.clientId) return res.status(503).send('GitHub sign-in is not configured.');
    const state = token(16);
    await db.q('INSERT INTO oauth_state(state, redirect) VALUES($1,$2)', [state, typeof req.query.next === 'string' ? req.query.next : '/']);
    const u = new URL('https://github.com/login/oauth/authorize');
    u.searchParams.set('client_id', creds.clientId);
    u.searchParams.set('redirect_uri', baseUrlFor(req) + '/auth/github/callback');
    u.searchParams.set('scope', 'read:user user:email');
    u.searchParams.set('state', state);
    res.redirect(u.toString());
  });

  app.get('/auth/github/callback', async (req, res) => {
    try {
      const creds = await githubCreds();
      const { code, state } = req.query;
      if (!code || !state) return res.redirect('/login?error=missing');
      const st = await db.q('DELETE FROM oauth_state WHERE state=$1 RETURNING redirect', [state]);
      if (!st.rowCount) return res.redirect('/login?error=state');
      const tok = await httpsJson('POST', 'https://github.com/login/oauth/access_token',
        { body: { client_id: creds.clientId, client_secret: creds.clientSecret, code, redirect_uri: baseUrlFor(req) + '/auth/github/callback' } });
      const accessToken = tok.json && tok.json.access_token;
      if (!accessToken) return res.redirect('/login?error=token');
      const me = await httpsJson('GET', 'https://api.github.com/user', { headers: { Authorization: 'Bearer ' + accessToken } });
      if (!me.json || !me.json.id) return res.redirect('/login?error=user');
      let email = me.json.email;
      if (!email) { const em = await httpsJson('GET', 'https://api.github.com/user/emails', { headers: { Authorization: 'Bearer ' + accessToken } }); if (Array.isArray(em.json)) { const p = em.json.find((x) => x.primary) || em.json[0]; email = p && p.email; } }
      await upsertUserAndWorkspace({ githubId: me.json.id, login: me.json.login, name: me.json.name, email, avatarUrl: me.json.avatar_url });
      const u = (await db.q('SELECT id FROM app_user WHERE github_id=$1', [me.json.id])).rows[0];
      const sess = await createSession(u.id, req.ip);
      res.cookie(COOKIE, sess, { httpOnly: true, sameSite: 'lax', maxAge: SESSION_TTL_MS });
      await db.q('INSERT INTO platform_audit(actor, action, detail) VALUES($1,$2,$3)', [me.json.login, 'sign-in', 'github']);
      res.redirect((st.rows[0].redirect) || '/');
    } catch (e) {
      res.redirect('/login?error=server');
    }
  });

  // Loopback-only dev login for local testing.
  app.post('/auth/dev-login', jsonParser, async (req, res) => {
    if (!c.devLogin) return res.status(404).json({ error: 'disabled' });
    const ip = req.ip || '';
    if (!/^(::1|::ffff:127\.|127\.)/.test(ip) && ip !== '') return res.status(403).json({ error: 'dev login is loopback only' });
    const login = String((req.body || {}).login || 'dev').replace(/[^a-z0-9_-]/gi, '').slice(0, 30) || 'dev';
    const githubId = 900000 + (parseInt(crypto.createHash('sha1').update(login).digest('hex').slice(0, 6), 16) % 90000);
    await upsertUserAndWorkspace({ githubId, login, name: login });
    const u = (await db.q('SELECT id FROM app_user WHERE github_id=$1', [githubId])).rows[0];
    const sess = await createSession(u.id, req.ip);
    res.cookie(COOKIE, sess, { httpOnly: true, sameSite: 'lax', maxAge: SESSION_TTL_MS });
    res.json({ ok: true });
  });

  app.post('/api/logout', async (req, res) => {
    await destroySession(req.cookies && req.cookies[COOKIE]);
    res.clearCookie(COOKIE);
    res.json({ ok: true });
  });
}

module.exports = { mount, getSession, createSession, destroySession, configured, githubCreds, buildManifest, storeGithubApp, httpsJson, baseUrlFor, cfg, COOKIE, token, pickWorkspace, FREE_LIMITS, DEFAULT_FEATURES };
