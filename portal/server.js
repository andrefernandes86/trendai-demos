'use strict';

/**
 * Holodeck — portal backend (multi-tenant).
 *
 * Sign-in is GitHub OAuth only (auth.js); the first person to sign in becomes
 * the platform owner, everyone else gets a workspace that stays `pending` until
 * the owner approves it (service-provider panel at /trendai). Each workspace
 * ("tenant") has its own Vision One keys and LLM endpoints, stored encrypted in
 * Postgres under forced row-level security (db.js + tenant-connections.js).
 *
 * The demo tool containers hold a single global config, so the current
 * workspace's connections are pushed to the shared tools — last-writer-wins
 * across workspaces, the model chosen for this phase. Secrets themselves are
 * isolated per tenant in the database; only the live push to the shared tools
 * is shared.
 */

const fs = require('fs');
const path = require('path');
const express = require('express');
const cookieParser = require('cookie-parser');
const { createProxyMiddleware } = require('http-proxy-middleware');
const { Syncer, testConnection, svcUrl } = require('./connections');
const { TenantConnectionStore } = require('./tenant-connections');
const { Platform } = require('./platform');
const db = require('./db');
const auth = require('./auth');
const tenancy = require('./tenancy');
const attacks = require('./attacks');
const integrations = require('./integrations');
const labhosts = require('./labhosts');

const PORT = process.env.PORTAL_PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');

// ---------------------------------------------------------------------------
// Demo apps proxied under a path prefix, all gated behind the portal login.
// ---------------------------------------------------------------------------
const DEMOS = {
  v1fs:      { target: svcUrl('v1fs', 'http://v1fs-scanner:8080'),            secure: true },
  appsec:    { target: svcUrl('appsec', 'http://app-sec:8000'),              secure: true },
  smish:     { target: svcUrl('smish', 'https://smish:5000'),                secure: false },
  siemcalc:  { target: svcUrl('siemcalc', 'http://siem-calc:80'),            secure: true },
  workload:  { target: svcUrl('workload', 'http://workload-protection:8000'), secure: true },
  aiscanner: { target: svcUrl('aiscanner', 'http://ai-scanner:8000'),        secure: true },
  v1chat:    { target: svcUrl('v1chat', 'http://v1-chatbot:8000'),           secure: true },
  aitarget:  { target: svcUrl('aitarget', 'http://ai-target:8000'),          secure: true },
  vulnapi:   { target: svcUrl('vulnapi', 'http://vuln-api:5000'),            secure: true },
  struts:    { target: svcUrl('struts', 'http://struts-target:8080'),        secure: true },
};

// ---------------------------------------------------------------------------
// Platform services: tenant Connections, Activity, Health
// ---------------------------------------------------------------------------
const platform = new Platform();
const syncer = new Syncer(null, (e) => platform.log(e)); // multi-tenant: no global store
const SYNC_INTERVAL_MS = Number(process.env.PLATFORM_SYNC_INTERVAL_MS || 60000);

const app = express();
app.set('etag', false);
app.use(cookieParser());
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
  next();
});
const jsonParser = express.json();

function sendPage(res, name) {
  res.sendFile(path.join(PUBLIC_DIR, name), { cacheControl: false, lastModified: false });
}

// Resolve the session onto req.auth for every request.
app.use(tenancy.attach);

// --- Auth + tenancy routes -------------------------------------------------
auth.mount(app, jsonParser);
tenancy.mount(app, jsonParser, (actor, action, detail) => platform.log({ event: `${action}`, detail: `${actor} · ${detail}`, source: actor }));

// Per-workspace activity (attack runs, lab deployments), stored under RLS.
function tenantEvent(tenantId, e) {
  db.tenantTx(tenantId, (c) => c.query(
    'INSERT INTO activity_event(tenant_id, tool, kind, event, detail, source) VALUES($1,$2,$3,$4,$5,$6)',
    [tenantId, e.tool || 'console', e.kind || 'info', e.event, e.detail || '', e.source || ''])).catch(() => {});
}
attacks.mount(app, jsonParser, tenancy, tenantEvent);
integrations.mount(app, jsonParser, tenancy, tenantEvent);
labhosts.mount(app, jsonParser, tenancy, tenantEvent);

app.get('/api/console/events', tenancy.requireWorkspace, async (req, res) => {
  const r = await tenancy.enterTenant(req, (c) => c.query('SELECT ts, tool, kind, event, detail, source FROM activity_event ORDER BY ts DESC LIMIT 40'));
  res.json({ events: r.rows });
});

// Compatibility shim: older client scripts poll /api/session.
app.get('/api/session', (req, res) => {
  res.json({
    authenticated: Boolean(req.auth),
    login: req.auth ? req.auth.login : null,
    name: req.auth ? req.auth.name : null,
    avatar: req.auth ? req.auth.avatar_url : null,
    isOwner: req.auth ? req.auth.is_owner : false,
    hasWorkspace: Boolean(req.auth && req.auth.workspace_id),
    hostLabel: process.env.PLATFORM_HOST_LABEL || '',
  });
});

// ---------------------------------------------------------------------------
// Demo reverse proxy plumbing (unchanged behaviour, auth gate updated)
// ---------------------------------------------------------------------------
function requireSessionForDemo(req, res, next) {
  if (req.auth && req.auth.workspace_id) return next();
  const accept = req.headers.accept || '';
  if (req.method === 'GET' && accept.includes('text/html')) return res.redirect('/signin');
  return res.status(401).send('Not authenticated');
}

function demoFromContext(req) {
  const ref = req.headers.referer || '';
  try {
    const p = new URL(ref).pathname;
    for (const name of Object.keys(DEMOS)) {
      if (p === '/' + name || p.startsWith('/' + name + '/')) return name;
    }
  } catch (_) { /* no/invalid referer */ }
  const cookie = req.cookies && req.cookies.x_app;
  return DEMOS[cookie] ? cookie : null;
}

function markActiveApp(proxyRes, _req, _res, name) {
  if ((proxyRes.headers['content-type'] || '').includes('text/html')) {
    const prev = proxyRes.headers['set-cookie'] || [];
    proxyRes.headers['set-cookie'] = [].concat(prev, `x_app=${name}; Path=/; SameSite=Lax`);
  }
  proxyRes.headers['cache-control'] = 'no-store, no-cache, must-revalidate';
  delete proxyRes.headers['etag'];
  delete proxyRes.headers['last-modified'];
  delete proxyRes.headers['expires'];
}

function makeProxy(name) {
  const cfg = DEMOS[name];
  return createProxyMiddleware({
    target: cfg.target,
    changeOrigin: true,
    secure: cfg.secure,
    xfwd: true,
    on: {
      proxyReq: (proxyReq) => proxyReq.setHeader('X-Forwarded-Prefix', '/' + name),
      proxyRes: (proxyRes, req, res) => markActiveApp(proxyRes, req, res, name),
    },
  });
}
const proxies = {};
for (const name of Object.keys(DEMOS)) proxies[name] = makeProxy(name);

// --- Page routing ----------------------------------------------------------
// Public pages (no session needed).
app.get(['/signin', '/signin.html', '/login', '/login.html'], (req, res) => {
  if (req.auth && req.auth.workspace_id) return res.redirect('/');
  if (req.auth && !req.auth.workspace_id) return res.redirect('/pending');
  sendPage(res, 'signin.html');
});
app.get(['/pending', '/pending.html'], (req, res) => {
  if (!req.auth) return res.redirect('/signin');
  if (req.auth.workspace_id) return res.redirect('/');
  sendPage(res, 'pending.html');
});

// Shell pages: require a session and an active workspace.
function shellPage(name) {
  return (req, res) => {
    if (!req.auth) return sendPage(res, 'signin.html');
    if (!req.auth.workspace_id) return sendPage(res, 'pending.html');
    sendPage(res, name);
  };
}
// Holodeck console (home) and its views.
app.get(['/', '/index.html', '/console'], shellPage('console.html'));
app.get('/console/run/:id', shellPage('attack.html'));
app.get('/console/campaign/:id', shellPage('campaign.html'));
app.get(['/console/coverage'], shellPage('coverage.html'));
app.get(['/console/infrastructure'], shellPage('infra.html'));
// Guided customer demo (light, story-led) keeps its own entry point.
app.get(['/welcome'], shellPage('welcome.html'));
app.get(['/guided', '/guided.html'], shellPage('guided.html'));
app.get(['/plan', '/plan.html'], shellPage('plan.html'));
app.get(['/run', '/run.html'], shellPage('run.html'));
app.get(['/browse'], shellPage('center.html'));
app.get(['/tools', '/dashboard', '/dashboard.html'], shellPage('dashboard.html'));
app.get(['/stories', '/stories.html'], shellPage('stories.html'));
app.get(['/solutions', '/solutions.html'], shellPage('solutions.html'));
app.get('/industry/:id', shellPage('industry.html'));
app.get('/story/:id', shellPage('story.html'));
app.get(['/activity', '/activity.html'], shellPage('activity.html'));
app.get(['/connections', '/connections.html'], shellPage('connections.html'));
app.get(['/workspace', '/workspace.html'], shellPage('workspace.html'));
app.get(['/system', '/system.html'], shellPage('system.html'));
app.get('/tool/:id', shellPage('tool.html'));

// Design mockups, served behind sign-in so they open on this domain.
const MOCKUP_DIR = path.join(__dirname, 'mockups');
app.get('/mockups/:name', (req, res) => {
  if (!req.auth) return res.redirect('/signin');
  const file = path.join(MOCKUP_DIR, String(req.params.name).replace(/[^a-z0-9-]/gi, '') + '.html');
  if (!fs.existsSync(file)) return res.status(404).send('No such mockup');
  res.type('html').send('<!doctype html><html lang="en"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1">' + fs.readFileSync(file, 'utf8') + '</html>');
});

// Service-provider (platform owner) panel.
app.get(['/trendai', '/trendai.html'], (req, res) => {
  if (!req.auth) return sendPage(res, 'signin.html');
  if (!req.auth.is_owner) return res.redirect('/');
  sendPage(res, 'trendai.html');
});

// --- Tenant Connections API (per workspace) --------------------------------
async function withStore(req, res, fn) {
  try {
    const store = await new TenantConnectionStore(req.tenantId).load();
    return await fn(store);
  } catch (e) {
    console.error('[connections]', e.message);
    return res.status(500).json({ error: 'connections store error' });
  }
}

app.get('/api/connections', tenancy.requireWorkspace, (req, res) =>
  withStore(req, res, (store) => {
    res.json({ ...store.masked(), sync: syncer.status(), sharedTools: true,
      pushedByYou: syncer.lastTenantId === req.tenantId, workspace: req.workspace.name });
  }));

app.put('/api/connections', jsonParser, tenancy.requireWorkspace, (req, res) =>
  withStore(req, res, async (store) => {
    try { store.update(req.body || {}); }
    catch (e) { return res.status(400).json({ error: e.message }); }
    await store.save();
    platform.log({ event: 'Connections updated', detail: req.workspace.name, source: req.auth.login });
    await syncer.syncAll('connections saved · ' + req.workspace.name, store);
    res.json({ ...store.masked(), sync: syncer.status(), sharedTools: true, pushedByYou: true, workspace: req.workspace.name });
  }));

app.post('/api/connections/test/:kind', jsonParser, tenancy.requireWorkspace, (req, res) =>
  withStore(req, res, async (store) => {
    res.json(await testConnection(store, req.params.kind, (req.body || {}).endpointId));
  }));

app.post('/api/connections/sync', tenancy.requireWorkspace, (req, res) =>
  withStore(req, res, async (store) => {
    await syncer.syncAll('manual sync · ' + req.workspace.name, store);
    res.json({ sync: syncer.status(), pushedByYou: true });
  }));

// --- Activity + health (any active workspace member) -----------------------
app.get('/api/activity', tenancy.requireWorkspace, async (req, res) => {
  const { tool, kind, q } = req.query;
  res.json(await platform.activity({ tool, kind, q: q ? String(q).slice(0, 200) : '' }));
});
app.get('/api/system', tenancy.requireWorkspace, async (_req, res) => {
  const h = await platform.health();
  res.json({ ...h, rls: db.status() });
});

app.get('/healthz', (_req, res) => res.json({ ok: true, db: db.status().rlsActive }));

// Static assets (css/js/svg). Pages are routed above; unmatched paths fall
// through to the demo proxy / catch-all.
app.use(express.static(PUBLIC_DIR, {
  index: false, extensions: [], etag: false, lastModified: false, cacheControl: false,
}));

// --- Demo reverse proxy (auth-gated) ---------------------------------------
for (const name of Object.keys(DEMOS)) {
  const pfx = '/' + name;
  app.use((req, res, next) => {
    if (req.path !== pfx && !req.path.startsWith(pfx + '/')) return next();
    if (req.path === pfx) return res.redirect(301, pfx + '/');
    return requireSessionForDemo(req, res, () => {
      req.url = req.url.slice(pfx.length) || '/';
      if (req.url[0] !== '/') req.url = '/' + req.url;
      proxies[name](req, res, next);
    });
  });
}

// Referer/cookie catch-all for an app's root-absolute requests.
app.use((req, res, next) => {
  const name = demoFromContext(req);
  if (!name) return next(); // -> 404
  return requireSessionForDemo(req, res, () => proxies[name](req, res, next));
});

// ---------------------------------------------------------------------------
async function start() {
  await db.bootstrap();
  const s = db.status();
  console.log(`[db] RLS ${s.rlsActive ? 'ACTIVE (forced)' : 'INACTIVE'} — ${s.reason || 'ok'}`);
  const swept = await attacks.sweepInterrupted().catch(() => null);
  if (swept && (swept.runs || swept.campaigns)) console.log(`[console] closed ${swept.runs} test(s) and ${swept.campaigns} unified demo(s) cut off by a restart`);
  app.listen(PORT, () => {
    console.log(`Holodeck portal listening on :${PORT}`);
    // The tools keep their config in memory, so after the portal or a tool
    // restarts, re-push the most recently saved workspace's connections
    // without waiting for someone to open the Connections page.
    const pushLatest = async (reason) => {
      try {
        if (!syncer.lastStore) {
          const store = await latestTenantStore();
          if (store) return void (await syncer.syncAll(reason, store));
        }
        await syncer.syncAll(reason);
      } catch (e) { console.error('[sync]', e.message); }
    };
    setTimeout(() => pushLatest('startup'), 5000);
    setInterval(() => pushLatest('interval'), SYNC_INTERVAL_MS);
  });
}

/** The workspace whose connections were saved most recently (last writer wins). */
async function latestTenantStore() {
  const r = await db.platformTx((c) => c.query('SELECT tenant_id FROM workspace_connection ORDER BY updated_at DESC LIMIT 1'));
  return r.rowCount ? new TenantConnectionStore(r.rows[0].tenant_id).load() : null;
}

start().catch((e) => { console.error('[portal] failed to start:', e); process.exit(1); });
