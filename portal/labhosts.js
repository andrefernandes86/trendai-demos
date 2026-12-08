'use strict';

/**
 * Lab hosts: machines the console manages over SSH. The user only enters an
 * address and credentials (or lets the console create the VM); every change on
 * the host happens through a button that runs an ALLOWLISTED action. Each
 * action records every command it ran and its output, as a job transcript.
 *
 * Security:
 *  - Each workspace has its own console SSH key pair (ed25519), encrypted at
 *    rest; the user authorizes the public half on their host.
 *  - The host's SSH key is pinned on first contact; a later mismatch is refused.
 *  - Passwords and the Vision One agent installer are encrypted per workspace;
 *    the installer's activation token is masked in transcripts.
 *  - Only the actions below can run; nothing typed by a user is executed.
 *  - Owner/admin only for adding hosts and running actions; one job per host
 *    at a time; everything is stored per workspace under forced RLS.
 */

const crypto = require('crypto');
const { Client, utils } = require('ssh2');
const db = require('./db');
const secrets = require('./secrets');

const EICAR_B64 = 'WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=';
const cut = (s, n = 3000) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n) + `\n… (${s.length - n} more characters)` : s; };
const sq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`; // single-quote for bash

// ---------------------------------------------------------------------------
// per-workspace secrets kept in the integration table
// ---------------------------------------------------------------------------

async function getSecret(tenantId, kind) {
  const r = await db.tenantTx(tenantId, (c) => c.query('SELECT data_enc FROM integration WHERE tenant_id=$1 AND kind=$2', [tenantId, kind]));
  return r.rowCount ? secrets.dec(r.rows[0].data_enc, true) : null;
}
async function putSecret(tenantId, kind, data) {
  await db.tenantTx(tenantId, (c) => c.query(
    `INSERT INTO integration(tenant_id, kind, data_enc, updated_at) VALUES($1,$2,$3, now())
     ON CONFLICT(tenant_id, kind) DO UPDATE SET data_enc=EXCLUDED.data_enc, updated_at=now()`, [tenantId, kind, secrets.enc(data)]));
}

/** The workspace's console SSH key pair, created on first use. */
async function consoleKey(tenantId) {
  let k = await getSecret(tenantId, 'console-ssh');
  if (!k) {
    const g = utils.generateKeyPairSync('ed25519', { comment: 'holodeck-console' });
    k = { privateKey: g.private, publicKey: g.public.trim() };
    await putSecret(tenantId, 'console-ssh', k);
  }
  return k;
}

/** Mask long token-like strings (activation tokens, keys) in a script. */
function maskSecrets(text) {
  return String(text).replace(/([A-Za-z0-9_\-+/=.]{28,})/g, (m) => m.slice(0, 4) + '••••' + m.slice(-4));
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

function fingerprint(key) { return 'SHA256:' + crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, ''); }

/** Open an SSH session to a host; pins the host key on first use. */
function connect(host, creds) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    let seen = null;
    conn.on('ready', () => resolve({ conn, hostKey: seen }));
    conn.on('error', (e) => reject(new Error(`SSH to ${host.address}:${host.port} failed: ${e.message}`)));
    conn.connect({
      host: host.address, port: host.port, username: host.username, readyTimeout: 15000, keepaliveInterval: 10000,
      ...(creds.password ? { password: creds.password } : { privateKey: creds.privateKey }),
      hostVerifier: (key) => {
        seen = fingerprint(key);
        const pinned = (host.facts || {}).hostKey;
        return !pinned || pinned === seen;
      },
    });
  }).catch((e) => {
    if (/handshake failed|verification/i.test(e.message) && (host.facts || {}).hostKey) {
      throw new Error(`The host's SSH key changed since it was added (pinned ${host.facts.hostKey}). Remove and re-add the host if this is expected.`);
    }
    throw e;
  });
}

/** Run one command; root steps go through sudo (password piped when we have one). */
function exec(conn, cmd, { root, user, password, stdin, timeout = 600000 } = {}) {
  const wrapped = root && user !== 'root'
    ? (password ? `sudo -S -p '' bash -lc ${sq(cmd)}` : `sudo -n bash -lc ${sq(cmd)}`)
    : `bash -lc ${sq(cmd)}`;
  return new Promise((resolve) => {
    const t = Date.now(); let out = ''; let done = false;
    const timer = setTimeout(() => { if (!done) { done = true; resolve({ code: 124, out: out + '\n(timed out)', ms: Date.now() - t }); } }, timeout);
    conn.exec(wrapped, (err, stream) => {
      if (err) { clearTimeout(timer); done = true; return resolve({ code: 255, out: err.message, ms: Date.now() - t }); }
      stream.on('data', (d) => { out += d; }).stderr.on('data', (d) => { out += d; });
      stream.on('close', (code) => { if (done) return; done = true; clearTimeout(timer); resolve({ code: code == null ? 0 : code, out, ms: Date.now() - t }); });
      if (root && user !== 'root' && password) stream.write(password + '\n');
      if (stdin != null) stream.write(stdin);
      stream.end();
    });
  });
}

// ---------------------------------------------------------------------------
// allowlisted actions
// ---------------------------------------------------------------------------

const VULNAPI_APP = `from flask import Flask, request, jsonify
import sqlite3
app = Flask(__name__)
DB = "/tmp/vulnerable.db"
def init_db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, password TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL, author_id INTEGER NOT NULL)")
    c.commit(); c.close()
def query_db(q, args=(), one=False):
    c = sqlite3.connect(DB); cur = c.cursor(); cur.execute(q, args); rv = cur.fetchall(); c.commit(); c.close()
    return (rv[0] if rv else None) if one else rv
@app.route("/register", methods=["POST"])
def register():
    query_db("INSERT INTO users (username, password) VALUES (?, ?)", (request.form.get("username"), request.form.get("password")))
    return jsonify({"message": "registered"})
@app.route("/posts", methods=["GET", "POST"])
def posts():
    if request.method == "POST":
        t, b, a = request.form.get("title"), request.form.get("content"), request.form.get("author_id")
        query_db(f"INSERT INTO posts (title, content, author_id) VALUES ('{t}', '{b}', {a})")  # deliberately injectable
        return jsonify({"message": "Post created!"})
    return jsonify([{"id": p[0], "title": p[1], "content": p[2]} for p in query_db("SELECT * FROM posts")])
@app.route("/")
def index():
    return "Vulnerable API (Holodeck lab)"
init_db()
app.run(host="0.0.0.0", port=5000)
`;

const KC = 'export KUBECONFIG=/etc/rancher/k3s/k3s.yaml; ';
const K8S_STATUS = KC + 'if command -v k3s >/dev/null; then k3s kubectl get nodes --no-headers 2>&1 | sed "s/^/node /"; echo "container-security pods:"; k3s kubectl get pods -n trendmicro-system --no-headers 2>/dev/null || echo "  (none)"; else echo "kubernetes: not installed"; fi';
const CS_CHART = 'https://github.com/trendmicro/visionone-container-security-helm/archive/main.tar.gz';

const AGENT_STATUS = 'if [ -x /opt/ds_agent/dsa_query ]; then systemctl is-active ds_agent || true; /opt/ds_agent/dsa_query -c GetAgentStatus | grep -Ei "AgentStatus|agentGuid|dsmUrl|ComputerName" || true; else echo "Vision One agent: not installed"; fi';

/**
 * Each action: label, what it does, and steps {title, cmd, root?, optional?}.
 * `cmd` may be a function of (host, ctx) for values the console controls.
 */
const ACTIONS = {
  check: {
    label: 'Check connection', what: 'Connects over SSH and reads the OS, Docker and Vision One agent state.',
    steps: [
      { title: 'Identity', cmd: 'echo "hostname=$(hostname)"; echo "user=$(whoami)"; uname -srm' },
      { title: 'Operating system', cmd: '. /etc/os-release 2>/dev/null && echo "os=$PRETTY_NAME" || echo "os=unknown"' },
      { title: 'Docker', cmd: 'docker --version 2>/dev/null || echo "docker: not installed"', optional: true },
      { title: 'Vision One agent', cmd: AGENT_STATUS, root: true, optional: true },
      { title: 'Lab targets', cmd: 'docker ps --filter name=holodeck- --format "{{.Names}} {{.Status}} {{.Ports}}" 2>/dev/null || true', root: true, optional: true },
      { title: 'Kubernetes', cmd: K8S_STATUS, root: true, optional: true },
    ],
  },
  'install-docker': {
    label: 'Install Docker', what: 'Installs and starts Docker from the distribution’s packages.',
    steps: [
      { title: 'Install Docker', root: true, cmd: 'if command -v docker >/dev/null; then echo "already installed: $(docker --version)"; elif command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io; elif command -v dnf >/dev/null; then dnf install -y -q docker; else echo "no apt-get or dnf on this host" >&2; exit 1; fi' },
      { title: 'Start Docker', root: true, cmd: 'systemctl enable --now docker && docker --version' },
    ],
  },
  'deploy-targets': {
    label: 'Deploy targets', what: 'Starts the Apache Struts (CVE-2017-5638) target on :8080 and the Vulnerable API on :5000.',
    steps: [
      { title: 'Write the Vulnerable API app', root: true, cmd: 'mkdir -p /opt/holodeck/vulnapi && cat > /opt/holodeck/vulnapi/app.py && wc -l /opt/holodeck/vulnapi/app.py', stdin: VULNAPI_APP },
      { title: 'Start the Struts target', root: true, cmd: 'docker rm -f holodeck-struts >/dev/null 2>&1; docker run -d --restart unless-stopped --name holodeck-struts -p 8080:8080 andrefernandes86/demo-apachestruts-target' },
      { title: 'Start the Vulnerable API', root: true, cmd: 'docker rm -f holodeck-vulnapi >/dev/null 2>&1; docker run -d --restart unless-stopped --name holodeck-vulnapi -p 5000:5000 -v /opt/holodeck/vulnapi:/app -w /app python:3.12-slim sh -c "pip install -q flask && python app.py"' },
      { title: 'Wait for both to answer', root: true, cmd: 'for i in $(seq 1 40); do a=$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/); b=$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:5000/); [ "$a" = 200 ] && [ "$b" = 200 ] && { echo "struts :8080 → HTTP $a, api :5000 → HTTP $b"; exit 0; }; sleep 3; done; echo "struts → $a, api → $b (still starting)"; exit 1' },
    ],
  },
  'install-agent': {
    label: 'Install Vision One agent', what: 'Runs the Server & Workload Protection installer you saved in the console, then checks the agent.',
    needsAgentInstaller: true,
    steps: [
      { title: 'Upload the installer', root: true, cmd: 'cat > /tmp/holodeck-v1-agent-install.sh && chmod 700 /tmp/holodeck-v1-agent-install.sh && wc -l /tmp/holodeck-v1-agent-install.sh', stdin: (h, ctx) => ctx.installer, showStdin: (h, ctx) => maskSecrets(ctx.installer) },
      { title: 'Run the installer', root: true, cmd: 'bash /tmp/holodeck-v1-agent-install.sh; rc=$?; rm -f /tmp/holodeck-v1-agent-install.sh; exit $rc', timeout: 900000 },
      { title: 'Agent status', root: true, cmd: 'sleep 5; ' + AGENT_STATUS },
    ],
  },
  'agent-status': {
    label: 'Agent status', what: 'Reads the Vision One agent’s service state and registration.',
    steps: [{ title: 'Agent status', root: true, cmd: AGENT_STATUS }],
  },
  'install-k8s': {
    group: 'kubernetes', label: 'Install Kubernetes', what: 'Installs single-node k3s (using the host’s Docker as its runtime) and Helm, then waits for the node to be Ready.',
    steps: [
      { title: 'Docker is required', root: true, cmd: 'docker --version || { echo "Install Docker first (Install Docker button)"; exit 1; }' },
      { title: 'Install k3s', root: true, timeout: 900000, cmd: 'if command -v k3s >/dev/null; then echo "already installed: $(k3s --version | head -1)"; else curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="server --docker --disable traefik --write-kubeconfig-mode 600" sh - 2>&1 | tail -n 15; fi' },
      { title: 'Install Helm', root: true, cmd: 'if command -v helm >/dev/null; then helm version --short; else curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | HELM_INSTALL_DIR=/usr/local/bin bash 2>&1 | tail -n 3 && helm version --short; fi' },
      { title: 'Wait for the node', root: true, cmd: KC + 'for i in $(seq 1 60); do k3s kubectl get nodes --no-headers 2>/dev/null | grep -q " Ready" && { k3s kubectl get nodes -o wide; exit 0; }; sleep 5; done; k3s kubectl get nodes; exit 1' },
    ],
  },
  'install-container-security': {
    group: 'kubernetes', label: 'Install Container Security', what: 'Installs Vision One Container Security on the cluster with the Helm overrides you saved, then lists its pods.',
    needsCsOverrides: true,
    steps: [
      { title: 'Kubernetes is required', root: true, cmd: KC + 'command -v k3s >/dev/null && command -v helm >/dev/null || { echo "Install Kubernetes first"; exit 1; }; k3s kubectl get nodes --no-headers' },
      { title: 'Upload the overrides', root: true, cmd: 'mkdir -p /opt/holodeck && umask 077 && cat > /opt/holodeck/cs-overrides.yaml && wc -l /opt/holodeck/cs-overrides.yaml', stdin: (h, ctx) => ctx.overrides, showStdin: (h, ctx) => maskSecrets(ctx.overrides) },
      { title: 'Helm install', root: true, timeout: 900000, cmd: KC + `set -o pipefail; helm upgrade --install trendmicro --namespace trendmicro-system --create-namespace --values /opt/holodeck/cs-overrides.yaml ${CS_CHART} --wait --timeout 12m 2>&1 | tail -n 20` },
      { title: 'Container Security pods', root: true, cmd: KC + 'k3s kubectl get pods -n trendmicro-system -o wide' },
    ],
  },
  'k8s-status': {
    group: 'kubernetes', label: 'Cluster status', what: 'Shows the node, the Container Security pods and its Helm release.',
    steps: [{ title: 'Cluster', root: true, cmd: K8S_STATUS }, { title: 'Helm release', root: true, optional: true, cmd: KC + 'helm list -n trendmicro-system 2>&1 || true' }],
  },
  'remove-container-security': {
    group: 'kubernetes', label: 'Remove Container Security', what: 'Uninstalls the Helm release (also remove the cluster in the Vision One console).',
    steps: [{ title: 'Uninstall', root: true, cmd: KC + 'helm uninstall trendmicro -n trendmicro-system 2>&1 || true; k3s kubectl delete ns trendmicro-system --ignore-not-found --wait=false; rm -f /opt/holodeck/cs-overrides.yaml; echo done' }],
  },
  'remove-k8s': {
    group: 'kubernetes', label: 'Remove Kubernetes', what: 'Uninstalls k3s from the host (Docker and the lab targets stay).',
    steps: [{ title: 'Uninstall k3s', root: true, timeout: 300000, cmd: 'if [ -x /usr/local/bin/k3s-uninstall.sh ]; then /usr/local/bin/k3s-uninstall.sh 2>&1 | tail -n 5; else echo "k3s is not installed"; fi' }],
  },
  'stop-targets': {
    label: 'Stop targets', what: 'Stops the lab targets (they can be started again).',
    steps: [{ title: 'Stop', root: true, cmd: 'docker stop holodeck-struts holodeck-vulnapi 2>&1 || true' }],
  },
  'start-targets': {
    label: 'Start targets', what: 'Starts the lab targets again.',
    steps: [{ title: 'Start', root: true, cmd: 'docker start holodeck-struts holodeck-vulnapi' }],
  },
  'remove-targets': {
    label: 'Remove targets', what: 'Deletes the lab target containers and files from the host.',
    steps: [{ title: 'Remove', root: true, cmd: 'docker rm -f holodeck-struts holodeck-vulnapi 2>&1 || true; rm -rf /opt/holodeck && echo "removed /opt/holodeck"' }],
  },
};

/**
 * Attacks that run ON a lab host (where its agent can see them). Each returns
 * steps in the same shape as actions; used by attacks.js.
 */
const HOST_ATTACKS = {
  'anti-malware': [
    { title: 'Download a malware test file', cmd: `curl -sS -m 15 -o /tmp/holodeck-eicar.com https://secure.eicar.org/eicar.com && echo "downloaded from secure.eicar.org" || { echo ${EICAR_B64} | base64 -d > /tmp/holodeck-eicar.com && echo "download failed; wrote the EICAR test string locally instead"; }; ls -l /tmp/holodeck-eicar.com 2>&1; sha256sum /tmp/holodeck-eicar.com 2>&1 || true` },
    { title: 'Is the file still there?', cmd: 'sleep 8; if [ -e /tmp/holodeck-eicar.com ]; then echo "STILL PRESENT"; ls -l /tmp/holodeck-eicar.com; rm -f /tmp/holodeck-eicar.com; else echo "GONE: removed or quarantined by real-time protection"; fi' },
  ],
  'web-reputation': [
    { title: 'Beacon to a malicious-rated URL', cmd: 'for u in http://wrs49.winshipway.com/ http://wrs65.winshipway.com/; do printf "%s → " "$u"; curl -sS -m 10 -o /dev/null -w "HTTP %{http_code}\\n" "$u" || echo "BLOCKED or failed"; done' },
  ],
  'integrity-monitoring': [
    { title: 'Add a backdoor account', root: true, cmd: 'useradd -M -s /usr/sbin/nologin hdbackdoor && grep "^hdbackdoor:" /etc/passwd' },
    { title: 'Wait, then remove it', root: true, cmd: 'sleep 10; userdel hdbackdoor && echo "removed hdbackdoor (the change to /etc/passwd and /etc/shadow already happened)"' },
  ],
  // Runtime attack inside a Kubernetes pod, then a privileged pod that
  // admission control should refuse. Everything lives in its own namespace.
  'container-runtime': [
    { title: 'Start a victim pod', root: true, cmd: KC + 'K="k3s kubectl"; $K create ns holodeck-attack --dry-run=client -o yaml | $K apply -f - >/dev/null; $K -n holodeck-attack delete pod hd-victim --ignore-not-found --wait >/dev/null; $K -n holodeck-attack run hd-victim --image=alpine:3.20 --restart=Never -- sleep 900 && $K -n holodeck-attack wait --for=condition=Ready pod/hd-victim --timeout=180s' },
    { title: 'Attacker activity inside the container', root: true, optional: true, cmd: KC + 'k3s kubectl -n holodeck-attack exec hd-victim -- sh -c \'echo "whoami: $(id)"; echo "--- read /etc/shadow"; head -n 3 /etc/shadow; echo "--- install attack tools"; apk add --no-cache -q curl nmap 2>&1 | tail -n 2; echo "--- drop a binary into /bin"; echo hd > /bin/hd-dropper && ls -l /bin/hd-dropper\'' },
    { title: 'Deploy a privileged pod', root: true, optional: true, cmd: KC + 'k3s kubectl -n holodeck-attack run hd-priv --image=alpine:3.20 --restart=Never --overrides=\'{"spec":{"hostPID":true,"containers":[{"name":"hd-priv","image":"alpine:3.20","command":["sleep","60"],"securityContext":{"privileged":true}}]}}\' 2>&1; echo "exit=$?"' },
    { title: 'Is the victim pod still running?', root: true, optional: true, cmd: KC + 'sleep 8; k3s kubectl -n holodeck-attack get pods -o wide 2>&1' },
    { title: 'Clean up', root: true, optional: true, cmd: KC + 'k3s kubectl delete ns holodeck-attack --wait=false 2>&1' },
  ],
  'log-inspection': [
    { title: 'Five failed SSH logins then a success', root: true, cmd: 'for i in 1 2 3 4 5; do logger -p auth.info -t "sshd[424$i]" "Failed password for root from 203.0.113.7 port 5132$i ssh2"; done; logger -p auth.info -t "sshd[4246]" "Accepted password for root from 203.0.113.7 port 51326 ssh2"; sleep 2; echo "--- entries from 203.0.113.7 now in the auth log:"; (grep -h "203.0.113.7" /var/log/auth.log /var/log/secure 2>/dev/null || journalctl --no-pager -n 200 2>/dev/null | grep 203.0.113.7) | tail -n 6 | cut -c1-170' },
  ],
};

// ---------------------------------------------------------------------------
// running steps on a host
// ---------------------------------------------------------------------------

const busy = new Set();

async function credsFor(tenantId, host) {
  if (host.auth_kind === 'password') return { password: host.secret_enc ? secrets.dec(host.secret_enc) : '' };
  return { privateKey: (await consoleKey(tenantId)).privateKey };
}

/**
 * Run a list of steps on a host. onStep(steps) is called as they progress.
 * Returns { ok, steps, hostKey }.
 */
async function runSteps(tenantId, host, stepDefs, ctx = {}, onStep = async () => {}) {
  const creds = await credsFor(tenantId, host);
  const steps = [];
  const push = async (s) => { steps.push(s); await onStep(steps); return s; };
  let session;
  const c0 = await push({ title: `SSH ${host.username}@${host.address}:${host.port}`, cmd: `ssh -p ${host.port} ${host.username}@${host.address}  (${host.auth_kind === 'password' ? 'password' : 'console key'})`, status: 'running', at: new Date().toISOString() });
  try {
    session = await connect(host, creds);
    Object.assign(c0, { status: 'done', out: `connected · host key ${session.hostKey}`, code: 0 });
    await onStep(steps);
  } catch (e) {
    Object.assign(c0, { status: 'error', out: e.message, code: 255 });
    await onStep(steps);
    return { ok: false, steps, error: e.message };
  }
  let ok = true;
  try {
    for (const d of stepDefs) {
      const cmd = typeof d.cmd === 'function' ? d.cmd(host, ctx) : d.cmd;
      const stdin = typeof d.stdin === 'function' ? d.stdin(host, ctx) : d.stdin;
      const shownIn = d.showStdin ? d.showStdin(host, ctx) : stdin;
      // Show exactly how it runs: root steps go through sudo as one bash script.
      const s = await push({ title: d.title, cmd: (d.root && host.username !== 'root' ? '# as root, via: sudo bash -c \'…\'\n' : '') + cmd + (stdin != null ? `\n<<< stdin (${Buffer.byteLength(stdin)} bytes)\n${cut(shownIn, 1200)}` : ''), status: 'running', at: new Date().toISOString() });
      const r = await exec(session.conn, cmd, { root: d.root, user: host.username, password: creds.password, stdin, timeout: d.timeout });
      const sudoFail = d.root && /sudo: a password is required|sudo: no tty present/i.test(r.out);
      Object.assign(s, { code: r.code, ms: r.ms, out: cut(r.out.trim() || '(no output)'),
        status: r.code === 0 ? 'done' : (d.optional ? 'warn' : 'error') });
      if (sudoFail) s.out += '\n\nThis user needs passwordless sudo (or add the host with its password).';
      await onStep(steps);
      if (r.code !== 0 && !d.optional) { ok = false; break; }
    }
  } finally { session.conn.end(); }
  return { ok, steps, hostKey: session.hostKey };
}

/** Pull facts (hostname, OS, docker, agent) out of a "check" transcript. */
function factsFrom(steps) {
  const all = steps.map((s) => s.out || '').join('\n');
  const f = {};
  const m = (re) => { const x = all.match(re); return x ? x[1].trim() : ''; };
  f.hostname = m(/hostname=(.+)/); f.os = m(/os=(.+)/);
  f.docker = /Docker version/i.test(all) ? m(/(Docker version [^,\n]+)/) : 'not installed';
  f.agent = /not installed/i.test((steps.find((s) => s.title === 'Vision One agent') || {}).out || '') ? 'not installed'
    : (/AgentStatus[^\n]*(green|online|active)|^active$/im.test(all) ? 'running' : (/ds_agent|AgentStatus/i.test(all) ? 'installed' : 'unknown'));
  f.targets = ((steps.find((s) => s.title === 'Lab targets') || {}).out || '').split('\n').filter((l) => l.startsWith('holodeck-')).length;
  const k = (steps.find((s) => s.title === 'Kubernetes') || {}).out || '';
  f.k8s = /not installed/.test(k) || !k ? 'not installed' : (/^node \S+\s+Ready/m.test(k) ? 'running' : 'not ready');
  f.containerSecurity = /container-security pods:\n(?!\s*\(none\))[\s\S]*Running/.test(k) ? 'running' : 'not installed';
  f.checkedAt = new Date().toISOString();
  return f;
}

// ---------------------------------------------------------------------------
// HTTP API
// ---------------------------------------------------------------------------

function publicHost(h) {
  const { secret_enc, ...rest } = h; // eslint-disable-line no-unused-vars
  return rest;
}

function mount(app, jsonParser, tenancy, onEvent) {
  const W = tenancy.requireWorkspace;
  const T = (rq, fn) => tenancy.enterTenant(rq, fn);
  const admin = (rq, rs) => { if (!['owner', 'admin'].includes(rq.workspace.role)) { rs.status(403).json({ error: 'Workspace owner or admin only' }); return false; } return true; };

  app.get('/api/labhosts/ssh-key', W, async (rq, rs) => {
    const k = await consoleKey(rq.tenantId);
    rs.json({ publicKey: k.publicKey, fingerprint: fingerprint(utils.parseKey(k.publicKey).getPublicSSH()) });
  });

  app.get('/api/labhosts/agent-installer', W, async (rq, rs) => {
    const a = await getSecret(rq.tenantId, 'v1-agent');
    rs.json({ set: !!(a && a.linux), lines: a && a.linux ? a.linux.split('\n').length : 0, preview: a && a.linux ? maskSecrets(a.linux).split('\n').slice(0, 3).join('\n') : '' });
  });
  app.put('/api/labhosts/agent-installer', jsonParser, W, async (rq, rs) => {
    if (!admin(rq, rs)) return;
    const script = String((rq.body || {}).linux || '').replace(/\r\n/g, '\n').trim();
    if (script && script.length > 200000) return rs.status(400).json({ error: 'That script is too large' });
    await putSecret(rq.tenantId, 'v1-agent', { linux: script });
    rs.json({ set: !!script });
  });

  app.get('/api/labhosts/container-security', W, async (rq, rs) => {
    const a = await getSecret(rq.tenantId, 'v1-container-security');
    const y = a && a.overrides;
    rs.json({ set: !!y, lines: y ? y.split('\n').length : 0 });
  });
  app.put('/api/labhosts/container-security', jsonParser, W, async (rq, rs) => {
    if (!admin(rq, rs)) return;
    const y = String((rq.body || {}).overrides || '').replace(/\r\n/g, '\n').trim();
    if (y.length > 100000) return rs.status(400).json({ error: 'That file is too large' });
    if (y && !/^\s*[A-Za-z_][\w-]*\s*:/m.test(y)) return rs.status(400).json({ error: 'That does not look like a Helm overrides YAML file' });
    await putSecret(rq.tenantId, 'v1-container-security', { overrides: y });
    rs.json({ set: !!y });
  });

  app.get('/api/labhosts', W, async (rq, rs) => {
    const r = await T(rq, (c) => c.query(`SELECT h.*, (SELECT row_to_json(j) FROM (SELECT id, action, status, created_at, finished_at FROM lab_job
      WHERE host_id=h.id ORDER BY created_at DESC LIMIT 1) j) AS last_job FROM lab_host h ORDER BY created_at`));
    rs.json({ hosts: r.rows.map(publicHost), actions: Object.fromEntries(Object.entries(ACTIONS).map(([k, a]) => [k, { label: a.label, what: a.what, group: a.group || 'workload' }])) });
  });

  app.post('/api/labhosts', jsonParser, W, async (rq, rs) => {
    if (!admin(rq, rs)) return;
    const b = rq.body || {};
    const address = String(b.address || '').trim();
    const name = String(b.name || address).trim().slice(0, 40);
    const username = String(b.username || '').trim();
    const port = Number(b.port || 22);
    if (!/^[a-zA-Z0-9.-]{1,253}$/.test(address)) return rs.status(400).json({ error: 'Address must be an IP or host name' });
    if (!/^[a-z_][a-z0-9_.-]{0,31}$/i.test(username)) return rs.status(400).json({ error: 'A valid SSH user name is required' });
    if (!(port > 0 && port < 65536)) return rs.status(400).json({ error: 'Port must be 1-65535' });
    const auth = b.authKind === 'password' ? 'password' : 'key';
    if (auth === 'password' && !b.password) return rs.status(400).json({ error: 'Password is required for password sign-in' });
    const ins = await T(rq, (c) => c.query(`INSERT INTO lab_host(tenant_id, name, address, port, username, auth_kind, secret_enc, provider, deployment_id)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`, [rq.tenantId, name || address, address, port, username, auth,
      auth === 'password' ? secrets.enc(String(b.password)) : null, b.provider === 'proxmox' ? 'proxmox' : 'ssh', b.deploymentId || null]));
    if (onEvent) onEvent(rq.tenantId, { tool: 'infrastructure', event: `Lab host added: ${name}`, detail: `${username}@${address}:${port}`, source: rq.auth.login });
    rs.status(201).json(publicHost(ins.rows[0]));
  });

  app.delete('/api/labhosts/:id', W, async (rq, rs) => {
    if (!admin(rq, rs)) return;
    await T(rq, (c) => c.query('DELETE FROM lab_host WHERE id=$1', [rq.params.id])).catch(() => {});
    rs.json({ ok: true });
  });

  app.post('/api/labhosts/:id/actions/:action', W, async (rq, rs) => {
    if (!admin(rq, rs)) return;
    const action = ACTIONS[rq.params.action];
    if (!action) return rs.status(400).json({ error: 'Unknown action' });
    const r = await T(rq, (c) => c.query('SELECT * FROM lab_host WHERE id=$1', [rq.params.id])).catch(() => ({ rowCount: 0 }));
    if (!r.rowCount) return rs.status(404).json({ error: 'No such lab host' });
    const host = r.rows[0];
    if (busy.has(host.id)) return rs.status(409).json({ error: 'Another action is still running on this host' });
    const ctx = {};
    if (action.needsAgentInstaller) {
      const a = await getSecret(rq.tenantId, 'v1-agent');
      if (!a || !a.linux) return rs.status(400).json({ error: 'Save the Vision One agent installer (Linux) first' });
      ctx.installer = a.linux;
    }
    if (action.needsCsOverrides) {
      const a = await getSecret(rq.tenantId, 'v1-container-security');
      if (!a || !a.overrides) return rs.status(400).json({ error: 'Save the Container Security Helm overrides first' });
      ctx.overrides = a.overrides;
    }
    const job = (await T(rq, (c) => c.query('INSERT INTO lab_job(tenant_id, host_id, action, requested_by) VALUES($1,$2,$3,$4) RETURNING *',
      [rq.tenantId, host.id, rq.params.action, rq.auth.login]))).rows[0];
    busy.add(host.id);
    const tenantId = rq.tenantId;
    const save = (steps, fin) => db.tenantTx(tenantId, (c) => c.query(
      `UPDATE lab_job SET steps=$3${fin ? ', status=$4, finished_at=now()' : ''} WHERE tenant_id=$1 AND id=$2`,
      fin ? [tenantId, job.id, JSON.stringify(steps), fin] : [tenantId, job.id, JSON.stringify(steps)]));
    (async () => {
      try {
        const out = await runSteps(tenantId, host, action.steps, ctx, (steps) => save(steps));
        const facts = { ...(host.facts || {}) };
        if (out.hostKey && !facts.hostKey) facts.hostKey = out.hostKey;
        if (rq.params.action === 'check' && out.ok) Object.assign(facts, factsFrom(out.steps));
        if (rq.params.action === 'deploy-targets' && out.ok) facts.targets = 2;
        if (rq.params.action === 'remove-targets' && out.ok) facts.targets = 0;
        if (rq.params.action === 'install-k8s' && out.ok) facts.k8s = 'running';
        if (rq.params.action === 'remove-k8s' && out.ok) Object.assign(facts, { k8s: 'not installed', containerSecurity: 'not installed' });
        if (rq.params.action === 'install-container-security' && out.ok) facts.containerSecurity = 'running';
        if (rq.params.action === 'remove-container-security' && out.ok) facts.containerSecurity = 'not installed';
        await db.tenantTx(tenantId, (c) => c.query('UPDATE lab_host SET facts=$2, status=$3, updated_at=now() WHERE id=$1',
          [host.id, JSON.stringify(facts), out.steps[0].status === 'done' ? 'reachable' : 'unreachable']));
        await save(out.steps, out.ok ? 'done' : 'error');
        if (onEvent) onEvent(tenantId, { tool: 'infrastructure', kind: out.ok ? 'info' : 'warn', event: `${action.label} on ${host.name}: ${out.ok ? 'done' : 'failed'}`, source: rq.auth.login });
      } catch (e) {
        await save([{ title: 'Error', cmd: '', out: e.message, status: 'error' }], 'error').catch(() => {});
      } finally { busy.delete(host.id); }
    })();
    rs.status(202).json({ id: job.id });
  });

  app.get('/api/labhosts/jobs/:id', W, async (rq, rs) => {
    const r = await T(rq, (c) => c.query('SELECT * FROM lab_job WHERE id=$1', [rq.params.id])).catch(() => ({ rowCount: 0 }));
    if (!r.rowCount) return rs.status(404).json({ error: 'No such job' });
    rs.json(r.rows[0]);
  });
}

/** Register a VM the console created (Proxmox) as a lab host, once. */
async function registerFromDeployment(tenantId, dep, address, username) {
  return db.tenantTx(tenantId, async (c) => {
    const ex = await c.query('SELECT id FROM lab_host WHERE deployment_id=$1', [dep.id]);
    if (ex.rowCount) { await c.query('UPDATE lab_host SET address=$2, updated_at=now() WHERE id=$1', [ex.rows[0].id, address]); return ex.rows[0].id; }
    const r = await c.query(`INSERT INTO lab_host(tenant_id, name, address, port, username, auth_kind, provider, deployment_id)
      VALUES($1,$2,$3,22,$4,'key','proxmox',$5) RETURNING id`, [tenantId, dep.name, address, username, dep.id]);
    return r.rows[0].id;
  });
}
async function unregisterDeployment(tenantId, depId) {
  await db.tenantTx(tenantId, (c) => c.query('DELETE FROM lab_host WHERE deployment_id=$1', [depId])).catch(() => {});
}

/** Load a lab host for an attack (RLS-scoped). */
async function getHost(tenantId, id) {
  const r = await db.tenantTx(tenantId, (c) => c.query('SELECT * FROM lab_host WHERE id=$1', [id])).catch(() => ({ rowCount: 0 }));
  return r.rowCount ? r.rows[0] : null;
}

module.exports = { mount, runSteps, getHost, HOST_ATTACKS, ACTIONS, consoleKey, maskSecrets, registerFromDeployment, unregisterDeployment, factsFrom };
