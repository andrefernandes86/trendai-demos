/* TrendAI Demo Center — guided-first flow helpers.
 * Load after /center.js and /demos.js. No sidebar; pages build their own top bar.
 */
(function () {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  async function guard() {
    let s;
    try { s = await (await fetch('/api/session')).json(); } catch (_) { location.href = '/signin'; return null; }
    if (!s.authenticated) { location.href = '/signin'; return null; }
    if (!s.hasWorkspace) { location.href = '/pending'; return null; }
    try { mountAccount(s); } catch (_) { /* non-fatal */ }
    return s;
  }

  async function api(path, opts = {}) {
    const init = { ...opts, headers: { ...(opts.body ? { 'Content-Type': 'application/json' } : {}), ...(opts.headers || {}) } };
    if (init.body && typeof init.body !== 'string') init.body = JSON.stringify(init.body);
    const r = await fetch(path, init);
    if (r.status === 401) { location.href = '/signin'; throw new Error('Not signed in'); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || d.detail || `HTTP ${r.status}`);
    return d;
  }

  // Account + workspace-switcher menu, injected into whatever top bar the page
  // already renders (into header.topbar .right, else a floating corner chip).
  let accountMounted = false;
  async function mountAccount(session) {
    if (accountMounted) return; accountMounted = true;
    if (!document.getElementById('tg-acct-css')) {
      const st = document.createElement('style'); st.id = 'tg-acct-css';
      st.textContent = `
        .tg-acct{position:relative;display:inline-flex}
        .tg-acct-btn{display:inline-flex;align-items:center;gap:8px;padding:5px 10px;border:1px solid var(--border,#e5e7eb);border-radius:999px;background:#fff;cursor:pointer;font:inherit;font-size:13px;color:var(--body,#1f2937)}
        .tg-acct-btn:hover{border-color:var(--red,#d71920)}
        .tg-ava{width:22px;height:22px;border-radius:50%;background:var(--red,#d71920);color:#fff;display:grid;place-items:center;font-size:11px;font-weight:700;overflow:hidden}
        .tg-ava img{width:100%;height:100%;object-fit:cover}
        .tg-menu{position:absolute;top:calc(100% + 8px);right:0;min-width:248px;background:#fff;border:1px solid var(--border,#e5e7eb);border-radius:14px;box-shadow:0 18px 50px rgba(15,23,42,.18);padding:8px;z-index:9999;display:none}
        .tg-menu.open{display:block}
        .tg-menu .hd{font-size:11px;letter-spacing:.04em;text-transform:uppercase;color:var(--muted,#6b7280);padding:8px 10px 4px}
        .tg-menu a,.tg-menu button.item{display:flex;align-items:center;gap:8px;width:100%;text-align:left;padding:8px 10px;border-radius:9px;color:var(--body,#1f2937);text-decoration:none;font-size:13.5px;border:0;background:none;cursor:pointer;font:inherit}
        .tg-menu a:hover,.tg-menu button.item:hover{background:#f6f7f9}
        .tg-menu .ws{justify-content:space-between}
        .tg-menu .ws .cur{color:var(--red,#d71920);font-size:12px}
        .tg-sep{height:1px;background:var(--border,#eef0f3);margin:6px 2px}
        .tg-acct-float{position:fixed;top:12px;right:16px;z-index:9999}`;
      document.head.appendChild(st);
    }
    let me = { workspaces: [] };
    try { me = await api('/api/me'); } catch (_) {}
    const wrap = document.createElement('div');
    wrap.className = 'tg-acct';
    const initials = (session.login || '?').slice(0, 2).toUpperCase();
    const ava = session.avatar ? `<img src="${esc(session.avatar)}" alt="">` : esc(initials);
    const cur = me.workspaces.find((w) => w.current) || me.workspaces[0] || {};
    const wsList = me.workspaces.map((w) => w.current
      ? `<div class="item ws"><span>${esc(w.name)}</span><span class="cur">current</span></div>`
      : (w.status === 'active'
          ? `<button class="item ws" data-ws="${esc(w.id)}"><span>${esc(w.name)}</span><span class="cur" style="color:var(--muted,#6b7280)">switch</span></button>`
          : `<div class="item ws"><span style="opacity:.6">${esc(w.name)}</span><span class="cur" style="color:var(--muted,#6b7280)">${esc(w.status)}</span></div>`)).join('');
    wrap.innerHTML = `
      <button class="tg-acct-btn" id="tg-acct-toggle" aria-haspopup="true" aria-expanded="false">
        <span class="tg-ava">${ava}</span><span>${esc(session.login || 'account')}</span>${icon('arrow', 14)}
      </button>
      <div class="tg-menu" id="tg-acct-menu" role="menu">
        <div class="hd">Workspace${cur.name ? ' · ' + esc(cur.name) : ''}</div>
        ${wsList || '<div class="item" style="opacity:.6">No workspaces</div>'}
        <div class="tg-sep"></div>
        <a href="/connections">Connections (keys & LLMs)</a>
        <a href="/workspace">Account &amp; workspaces</a>
        ${session.isOwner ? '<a href="/trendai">Service provider panel</a>' : ''}
        <div class="tg-sep"></div>
        <button class="item" id="tg-signout">Sign out</button>
      </div>`;
    const host = document.querySelector('header.topbar .right');
    if (host) { host.style.display = 'inline-flex'; host.style.alignItems = 'center'; host.style.gap = '14px'; host.appendChild(wrap); }
    else { wrap.classList.add('tg-acct-float'); document.body.appendChild(wrap); }
    const btn = wrap.querySelector('#tg-acct-toggle');
    const menu = wrap.querySelector('#tg-acct-menu');
    btn.addEventListener('click', (e) => { e.stopPropagation(); const o = menu.classList.toggle('open'); btn.setAttribute('aria-expanded', o); });
    document.addEventListener('click', (e) => { if (!wrap.contains(e.target)) menu.classList.remove('open'); });
    wrap.querySelectorAll('[data-ws]').forEach((b) => b.addEventListener('click', async () => {
      try { await api('/api/workspace/switch', { method: 'POST', body: { id: b.getAttribute('data-ws') } }); location.reload(); } catch (err) { alert(err.message); }
    }));
    wrap.querySelector('#tg-signout').addEventListener('click', async () => {
      try { await fetch('/api/logout', { method: 'POST' }); } catch (_) {}
      location.href = '/signin';
    });
  }

  // Goal id -> Vision One solution ids it maps to.
  const GOAL_SOL = {
    ai: ['ai'], file: ['file'], endpoint: ['workload', 'endpoint'], network: ['network'],
    cloud: ['cloud'], asrm: ['asrm'], compliance: ['xdr', 'asrm'], xdr: ['xdr'],
  };
  const GOALS = [
    { id: 'ai', title: 'Secure our AI assistants & LLMs', desc: 'Prompt injection, jailbreaks, data leaks · AI Guard' },
    { id: 'file', title: 'Stop malware in files & uploads', desc: 'Shares, documents, cloud storage · File Security' },
    { id: 'endpoint', title: 'Ransomware & endpoint protection', desc: 'Servers, workloads, endpoints' },
    { id: 'network', title: 'Network & OT threat detection', desc: 'Traffic, exploits, C2, OT protocols' },
    { id: 'cloud', title: 'Cloud, container & API security', desc: 'Vulnerable APIs, Kubernetes, posture' },
    { id: 'asrm', title: 'Exposure & risk management', desc: 'Attack surface, prioritised risk · CREM' },
    { id: 'compliance', title: 'Compliance evidence', desc: 'PCI DSS, HIPAA, NIS2, DORA' },
    { id: 'xdr', title: 'Investigate & respond (XDR)', desc: 'Workbench, threat intel, Agentic SIEM' },
  ];

  function solName(id) {
    const C = window.TRENDAI_CENTER || { SOLUTIONS: [] };
    return (C.SOLUTIONS.find((s) => s.id === id) || {}).name || id;
  }

  /** answers = { industry, goals:[], minutes, depth } -> { industry, stories:[], totalMin } */
  function recommend(ans) {
    const C = window.TRENDAI_CENTER;
    const ind = C.INDUSTRIES.find((i) => i.id === ans.industry) || C.INDUSTRIES[0];
    const sols = new Set();
    (ans.goals || []).forEach((g) => (GOAL_SOL[g] || []).forEach((s) => sols.add(s)));
    let stories = ind.stories.filter((s) => (sols.size ? sols.has(s.solution) : true));
    // Top up so there are always at least 3 demos to show (featured first), without duplicating.
    if (stories.length < 3) {
      const extra = ind.stories.filter((s) => !stories.includes(s)).sort((a, b) => (b.featured ? 1 : 0) - (a.featured ? 1 : 0));
      stories = stories.concat(extra).slice(0, Math.max(3, stories.length));
    }
    stories = stories.slice().sort((a, b) => (b.featured ? 1 : 0) - (a.featured ? 1 : 0));
    const budget = ans.minutes || 30;
    const out = [];
    let t = 0;
    for (const s of stories) {
      if (out.length >= 1 && t + s.minutes > budget + 5) continue;
      out.push(s); t += s.minutes;
      if (t >= budget) break;
    }
    if (out.length < 2) for (const s of stories) { if (!out.includes(s)) { out.push(s); if (out.length >= Math.min(2, stories.length)) break; } }
    return { industry: ind, stories: out, totalMin: out.reduce((a, s) => a + s.minutes, 0) };
  }

  const store = {
    get(k, d) { try { return JSON.parse(sessionStorage.getItem('aitr.' + k)) ?? d; } catch (_) { return d; } },
    set(k, v) { try { sessionStorage.setItem('aitr.' + k, JSON.stringify(v)); } catch (_) {} },
  };

  const ICONS = {
    bank: '<path d="M3 10 12 4l9 6"/><path d="M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18"/>',
    heart: '<path d="M12 21s-7-4.4-9.3-9A5.3 5.3 0 0 1 12 6.6 5.3 5.3 0 0 1 21.3 12C19 16.6 12 21 12 21z"/>',
    factory: '<path d="M3 21V10l6 4V10l6 4V6l6 4v11z"/>',
    cart: '<path d="M4 7h16l-1.5 9h-13z"/><path d="M8 7V5a4 4 0 0 1 8 0v2"/>',
    gov: '<path d="M3 21h18M5 21V10M19 21V10"/><path d="M3 10 12 3l9 7z"/>',
    other: '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    spark: '<path d="M13 3l3 7 7 1-5 5 1 7-6-3-6 3 1-7-5-5 7-1z"/>',
  };
  function icon(name, size = 18) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ICONS.other}</svg>`;
  }
  function topbar({ progressPct, stepLabel, dots, exitHref = '/', right } = {}) {
    let mid = '';
    if (dots != null) {
      const d = Array.from({ length: dots.total }, (_, i) => `<span class="dot${i < dots.done ? ' on' : ''}"></span>`).join('');
      mid = `<div class="progress"><div class="dots">${d}<span class="step-label" style="margin-left:8px">${esc(dots.label || '')}</span></div></div>`;
    } else if (progressPct != null) {
      mid = `<div class="progress"><div class="rail"><span style="width:${progressPct}%"></span></div><span class="step-label">${esc(stepLabel || '')}</span></div>`;
    } else {
      mid = '<div class="spacer"></div>';
    }
    return `<header class="topbar">
      <a class="brand" href="/"><span class="brand-mark">AI</span><span style="display:flex;flex-direction:column;line-height:1.1"><span class="brand-name">TrendAI</span><span class="brand-sub">Vision One · Demo Center</span></span></a>
      ${mid}
      <div class="right">${right || `<a class="quiet" href="${exitHref}">Exit</a>`}</div>
    </header>`;
  }

  window.TG = { esc, guard, api, GOALS, GOAL_SOL, solName, recommend, store, icon, topbar, mountAccount };
})();
