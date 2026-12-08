'use strict';

/**
 * Infrastructure integrations: deploy demo labs (attack targets) into the
 * workspace's own AWS account or Proxmox cluster, then tear them down.
 *
 * Guardrails:
 *  - Credentials are per workspace, AES-GCM encrypted (secrets.js) in the
 *    `integration` table under forced RLS; the browser only sees hints.
 *  - Only templates from Holodeck's own catalog (labs/) can be deployed.
 *    Nothing user-supplied is executed as a template or command.
 *  - AWS labs are reachable only from a CIDR the user sets (the template
 *    rejects 0.0.0.0/0); every resource is tagged holodeck=true.
 *  - Saving credentials, deploying and tearing down need workspace
 *    owner/admin, and the workspace's aws/proxmox feature flag.
 *  - Every deploy and teardown is recorded on the deployment row.
 */

const fs = require('fs');
const net = require('net');
const path = require('path');
const https = require('https');
const db = require('./db');
const secrets = require('./secrets');
const labhosts = require('./labhosts');

const KINDS = ['aws', 'proxmox'];
const LABS = {
  aws: [{
    id: 'holodeck-targets', file: 'aws/holodeck-targets.yaml',
    name: 'Attack targets on EC2',
    summary: 'One EC2 instance running the Apache Struts (CVE-2017-5638) and Vulnerable REST API targets, reachable only from your CIDR.',
    provides: ['struts', 'vulnapi'], cost: '≈ US$0.02/h (t3.small) while it runs',
    params: [
      { key: 'allowedCidr', label: 'Who can reach the targets', required: true, hint: 'Pre-filled with this Holodeck host’s public IP (/32).', pattern: '^(\\d{1,3}\\.){3}\\d{1,3}/(1[6-9]|2\\d|3[0-2])$' },
      { key: 'instanceType', label: 'Instance size', options: ['t3.micro', 't3.small', 't3.medium'], default: 't3.small' },
      { key: 'agentInstallCommand', label: 'Vision One agent install command (optional)', secret: true, hint: 'Paste the Linux one-liner from Vision One so attacks on this lab can be confirmed.' },
    ],
  }],
  proxmox: [{
    id: 'holodeck-targets-vm', name: 'Lab VM (attack targets + lab host)',
    summary: 'Clones your Holodeck template (prepared once with labs/proxmox/build-template.sh), sets its IP and the console SSH key through cloud-init, starts it, and adds it under Lab hosts so every button works on it right away.',
    provides: ['struts', 'vulnapi', 'labhost'], cost: 'Your own hardware',
    params: [
      { key: 'templateVmid', label: 'Template VM ID', required: true, hint: 'The VM template built with build-template.sh.', pattern: '^\\d{3,9}$', placeholder: '9100' },
      { key: 'ipMode', label: 'IP address', options: ['dhcp', 'static'], default: 'static', hint: 'Static is recommended: you know the address before it boots.' },
      { key: 'ipCidr', label: 'Static IP / prefix', showIf: { ipMode: 'static' }, placeholder: '192.168.1.60/24', pattern: '^(\\d{1,3}\\.){3}\\d{1,3}/([89]|[12]\\d|3[0-2])$' },
      { key: 'gateway', label: 'Gateway', showIf: { ipMode: 'static' }, placeholder: '192.168.1.1', pattern: '^(\\d{1,3}\\.){3}\\d{1,3}$' },
      { key: 'dns', label: 'DNS server (optional)', showIf: { ipMode: 'static' }, placeholder: '192.168.1.1', pattern: '^(\\d{1,3}\\.){3}\\d{1,3}$' },
      { key: 'bridge', label: 'Network bridge (optional)', hint: 'Leave empty to keep the template’s.', placeholder: 'vmbr0', pattern: '^[A-Za-z0-9._-]{1,15}$' },
      { key: 'vlan', label: 'VLAN tag (optional)', placeholder: '40', pattern: '^\\d{1,4}$' },
      { key: 'sshUser', label: 'SSH user', default: 'holodeck', pattern: '^[a-z_][a-z0-9_-]{0,31}$', hint: 'Created by cloud-init with passwordless sudo and the console key.' },
      { key: 'cores', label: 'CPU cores', options: ['1', '2', '4'], default: '2' },
      { key: 'memory', label: 'Memory (MB)', options: ['2048', '4096', '8192'], default: '4096', hint: '4096+ if you will install Kubernetes and Container Security.' },
      { key: 'registerHost', label: 'Add it under Lab hosts', options: ['yes', 'no'], default: 'yes' },
    ],
    validate(p) {
      if (p.ipMode === 'static') {
        if (!p.ipCidr || !p.gateway) throw new Error('A static IP needs the IP/prefix and the gateway');
      } else { delete p.ipCidr; delete p.gateway; delete p.dns; }
      for (const k of ['ipCidr', 'gateway', 'dns']) {
        if (p[k] && p[k].split('/')[0].split('.').some((o) => Number(o) > 255)) throw new Error(`${k === 'ipCidr' ? 'Static IP' : k} is not a valid address`);
      }
      if (p.vlan && !(Number(p.vlan) >= 1 && Number(p.vlan) <= 4094)) throw new Error('VLAN tag must be 1-4094');
      if (p.vlan && !p.bridge) throw new Error('Set the bridge when using a VLAN tag');
    },
  }],
};
const LAB_BY_ID = Object.fromEntries(Object.entries(LABS).flatMap(([p, ls]) => ls.map((l) => [p + ':' + l.id, { ...l, provider: p }])));

const hint = (s) => { s = String(s || ''); return s ? '••••' + s.slice(-4) : ''; };
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24) || 'lab';

// ---------------------------------------------------------------------------
// credential store (per workspace, encrypted, RLS)
// ---------------------------------------------------------------------------

async function getCreds(tenantId, kind) {
  const r = await db.tenantTx(tenantId, (c) => c.query('SELECT data_enc FROM integration WHERE tenant_id=$1 AND kind=$2', [tenantId, kind]));
  return r.rowCount ? secrets.dec(r.rows[0].data_enc, true) : null;
}
async function putCreds(tenantId, kind, data) {
  await db.tenantTx(tenantId, (c) => c.query(
    `INSERT INTO integration(tenant_id, kind, data_enc, updated_at) VALUES($1,$2,$3, now())
     ON CONFLICT(tenant_id, kind) DO UPDATE SET data_enc=EXCLUDED.data_enc, updated_at=now()`, [tenantId, kind, secrets.enc(data)]));
}
async function delCreds(tenantId, kind) {
  await db.tenantTx(tenantId, (c) => c.query('DELETE FROM integration WHERE tenant_id=$1 AND kind=$2', [tenantId, kind]));
}

function masked(kind, d) {
  if (!d) return { configured: false };
  if (kind === 'aws') return { configured: true, region: d.region, accessKeyIdHint: hint(d.accessKeyId), account: d.account || '', sessionToken: !!d.sessionToken };
  return { configured: true, url: d.url, node: d.node, tokenIdHint: d.tokenId ? d.tokenId.split('!')[0] + '!' + hint(d.tokenId.split('!')[1]) : '', verifyTls: !!d.verifyTls, version: d.version || '' };
}

// ---------------------------------------------------------------------------
// AWS (CloudFormation + STS)
// ---------------------------------------------------------------------------

function awsClients(d) {
  const { CloudFormationClient } = require('@aws-sdk/client-cloudformation');
  const { STSClient } = require('@aws-sdk/client-sts');
  const credentials = { accessKeyId: d.accessKeyId, secretAccessKey: d.secretAccessKey, ...(d.sessionToken ? { sessionToken: d.sessionToken } : {}) };
  return { cfn: new CloudFormationClient({ region: d.region, credentials, maxAttempts: 2 }), sts: new STSClient({ region: d.region, credentials, maxAttempts: 2 }) };
}

async function awsTest(d) {
  const { GetCallerIdentityCommand } = require('@aws-sdk/client-sts');
  const id = await awsClients(d).sts.send(new GetCallerIdentityCommand({}));
  return { ok: true, account: id.Account, arn: id.Arn, message: `Signed in as ${id.Arn}` };
}

async function awsDeploy(d, lab, dep) {
  const { CreateStackCommand } = require('@aws-sdk/client-cloudformation');
  const p = dep.params;
  const stackName = `holodeck-${slug(dep.name)}-${dep.id.slice(0, 8)}`;
  const body = fs.readFileSync(path.join(__dirname, 'labs', lab.file), 'utf8');
  const out = await awsClients(d).cfn.send(new CreateStackCommand({
    StackName: stackName, TemplateBody: body,
    Parameters: [
      { ParameterKey: 'AllowedCidr', ParameterValue: p.allowedCidr },
      { ParameterKey: 'InstanceType', ParameterValue: p.instanceType || 't3.small' },
      { ParameterKey: 'LabName', ParameterValue: `hd-${slug(dep.name)}`.slice(0, 40) },
      { ParameterKey: 'AgentInstallCommand', ParameterValue: p.agentInstallCommand || '' },
    ],
    Tags: [{ Key: 'holodeck', Value: 'true' }, { Key: 'holodeck-deployment', Value: dep.id }, { Key: 'holodeck-workspace', Value: dep.tenant_id }],
  }));
  return { externalId: out.StackId, message: `Creating stack ${stackName}` };
}

async function awsRefresh(d, dep) {
  const { DescribeStacksCommand, DescribeStackEventsCommand } = require('@aws-sdk/client-cloudformation');
  const { cfn } = awsClients(d);
  let st;
  try { st = (await cfn.send(new DescribeStacksCommand({ StackName: dep.external_id }))).Stacks[0]; }
  catch (e) { if (/does not exist/i.test(e.message)) return { status: 'deleted', message: 'Stack is gone' }; throw e; }
  const s = st.StackStatus;
  if (s === 'CREATE_COMPLETE') {
    const o = Object.fromEntries((st.Outputs || []).map((x) => [x.OutputKey, x.OutputValue]));
    return { status: 'ready', message: 'Stack ready (targets may need ~2 min to boot)',
      outputs: { publicIp: o.PublicIp, hostname: o.Hostname, instanceId: o.InstanceId, strutsUrl: o.StrutsUrl, vulnApiUrl: o.VulnApiUrl, region: d.region } };
  }
  if (s === 'DELETE_COMPLETE') return { status: 'deleted', message: 'Stack deleted' };
  if (s === 'DELETE_IN_PROGRESS') return { status: 'deleting', message: s };
  if (/IN_PROGRESS$/.test(s) && !/ROLLBACK/.test(s)) return { status: 'creating', message: s };
  let why = st.StackStatusReason || s;
  try {
    const ev = (await cfn.send(new DescribeStackEventsCommand({ StackName: dep.external_id }))).StackEvents || [];
    const f = ev.find((x) => /FAILED$/.test(x.ResourceStatus) && x.ResourceStatusReason);
    if (f) why = `${f.LogicalResourceId}: ${f.ResourceStatusReason}`;
  } catch (_) { /* keep stack reason */ }
  return { status: 'failed', message: why };
}

async function awsTeardown(d, dep) {
  const { DeleteStackCommand } = require('@aws-sdk/client-cloudformation');
  await awsClients(d).cfn.send(new DeleteStackCommand({ StackName: dep.external_id }));
  return { status: 'deleting', message: 'Deleting stack' };
}

// ---------------------------------------------------------------------------
// Proxmox VE (REST API, API token)
// ---------------------------------------------------------------------------

function pve(d, method, p, form) {
  return new Promise((resolve, reject) => {
    const u = new URL(d.url.replace(/\/+$/, '') + '/api2/json' + p);
    const data = form ? new URLSearchParams(form).toString() : null;
    const req = https.request(u, {
      method, timeout: 20000, rejectUnauthorized: !!d.verifyTls,
      headers: { Authorization: `PVEAPIToken=${d.tokenId}=${d.tokenSecret}`, Accept: 'application/json',
        ...(data ? { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(data) } : {}) },
    }, (res) => {
      const ch = []; res.on('data', (c) => ch.push(c));
      res.on('end', () => {
        const t = Buffer.concat(ch).toString('utf8'); let j = null; try { j = JSON.parse(t); } catch (_) { /* */ }
        if (res.statusCode >= 400) return reject(new Error(`Proxmox ${method} ${p}: HTTP ${res.statusCode} ${(j && (j.message || JSON.stringify(j.errors))) || res.statusMessage || ''}`.trim()));
        resolve(j ? j.data : t);
      });
    });
    req.on('timeout', () => req.destroy(new Error('Proxmox did not answer in 20s')));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

async function pveTest(d) {
  const v = await pve(d, 'GET', '/version');
  const nodes = await pve(d, 'GET', '/nodes');
  const names = (nodes || []).map((n) => n.node);
  if (d.node && !names.includes(d.node)) throw new Error(`Node "${d.node}" not found (nodes: ${names.join(', ') || 'none'})`);
  return { ok: true, version: v.version, nodes: names, message: `Proxmox VE ${v.version} · nodes: ${names.join(', ')}` };
}

async function pveWaitTask(d, upid, maxMs = 15 * 60000) {
  const t = Date.now();
  while (Date.now() - t < maxMs) {
    const s = await pve(d, 'GET', `/nodes/${encodeURIComponent(d.node)}/tasks/${encodeURIComponent(upid)}/status`);
    if (s.status === 'stopped') { if (s.exitstatus !== 'OK') throw new Error('Proxmox task failed: ' + s.exitstatus); return; }
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error('Proxmox task timed out');
}

// Clone → configure → start run in the background; progress lands on the row.
/** The cloud-init + hardware settings applied to a fresh clone. */
function pveVmConfig(p, dep, publicKey) {
  const cfg = { cores: p.cores || 2, memory: p.memory || 4096, tags: 'holodeck', description: `Holodeck lab ${dep.id}`,
    ciuser: p.sshUser || 'holodeck',
    // Proxmox wants sshkeys URL-encoded inside the (also encoded) form body.
    sshkeys: encodeURIComponent(publicKey + '\n').replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()),
    ipconfig0: p.ipMode === 'static' ? `ip=${p.ipCidr},gw=${p.gateway}` : 'ip=dhcp' };
  if (p.ipMode === 'static' && p.dns) cfg.nameserver = p.dns;
  if (p.bridge) cfg.net0 = `virtio,bridge=${p.bridge}${p.vlan ? ',tag=' + p.vlan : ''}`;
  return cfg;
}

async function pveDeploy(d, lab, dep, update) {
  const p = dep.params;
  const { publicKey } = await labhosts.consoleKey(dep.tenant_id);
  const vmid = String(await pve(d, 'GET', '/cluster/nextid'));
  const name = `hd-${slug(dep.name)}`.slice(0, 40);
  const node = encodeURIComponent(d.node);
  (async () => {
    try {
      await update({ external_id: `${d.node}/${vmid}`, message: `Cloning template ${p.templateVmid} → VM ${vmid}` });
      const upid = await pve(d, 'POST', `/nodes/${node}/qemu/${encodeURIComponent(p.templateVmid)}/clone`, { newid: vmid, name, full: 1 });
      await pveWaitTask(d, upid);
      await update({ message: `Configuring VM ${vmid}: ${p.ipMode === 'static' ? 'IP ' + p.ipCidr : 'DHCP'}, user ${p.sshUser || 'holodeck'}, console SSH key` });
      await pve(d, 'POST', `/nodes/${node}/qemu/${vmid}/config`, pveVmConfig(p, dep, publicKey));
      await pve(d, 'POST', `/nodes/${node}/qemu/${vmid}/status/start`);
      await update({ message: p.ipMode === 'static' ? `VM ${vmid} started; waiting for SSH on ${p.ipCidr.split('/')[0]}` : `VM ${vmid} started; waiting for the guest agent to report an IP` });
    } catch (e) { await update({ status: 'failed', message: e.message }); }
  })();
  return { externalId: `${d.node}/${vmid}`, message: `Cloning into VM ${vmid}` };
}

async function pveRefresh(d, dep) {
  if (!dep.external_id) return { status: dep.status, message: dep.message };
  const [node, vmid] = dep.external_id.split('/');
  let cur;
  try { cur = await pve(d, 'GET', `/nodes/${encodeURIComponent(node)}/qemu/${vmid}/status/current`); }
  catch (e) { if (/HTTP (404|500)/.test(e.message) && dep.status === 'deleting') return { status: 'deleted', message: 'VM removed' }; throw e; }
  if (dep.status === 'deleting') return { status: 'deleting', message: `VM ${vmid}: ${cur.status}` };
  if (cur.status !== 'running') return { status: 'creating', message: `VM ${vmid}: ${cur.status}` };
  const p = dep.params || {};
  const ready = async (ip) => {
    if (!(await tcpOpen(ip, 22))) return { status: 'creating', message: `VM ${vmid} running at ${ip}; waiting for SSH (first boot installs packages, a few minutes)` };
    return { status: 'ready', message: `VM ${vmid} running at ${ip}`,
      outputs: { publicIp: ip, hostname: cur.name, vmid, node, sshUser: p.sshUser || 'holodeck', strutsUrl: `http://${ip}:8080`, vulnApiUrl: `http://${ip}:5000` } };
  };
  if (p.ipMode === 'static' && p.ipCidr) return ready(p.ipCidr.split('/')[0]);
  try {
    const ifs = await pve(d, 'GET', `/nodes/${encodeURIComponent(node)}/qemu/${vmid}/agent/network-get-interfaces`);
    const ip = ((ifs && ifs.result) || []).flatMap((i) => i['ip-addresses'] || [])
      .map((a) => a['ip-address']).find((a) => /^\d+\.\d+\.\d+\.\d+$/.test(a) && !a.startsWith('127.'));
    if (!ip) return { status: 'creating', message: `VM ${vmid} running; no IPv4 yet` };
    return ready(ip);
  } catch (_) {
    return { status: 'creating', message: `VM ${vmid} running; guest agent not answering yet` };
  }
}

function tcpOpen(host, port, ms = 3000) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port, timeout: ms });
    const done = (v) => { s.destroy(); resolve(v); };
    s.on('connect', () => done(true)); s.on('timeout', () => done(false)); s.on('error', () => done(false));
  });
}

async function pveTeardown(d, dep) {
  const [node, vmid] = dep.external_id.split('/');
  const n = encodeURIComponent(node);
  (async () => {
    try { const up = await pve(d, 'POST', `/nodes/${n}/qemu/${vmid}/status/stop`); await pveWaitTask({ ...d, node }, up, 120000); } catch (_) { /* may already be stopped */ }
    try { await pve(d, 'DELETE', `/nodes/${n}/qemu/${vmid}?purge=1&destroy-unreferenced-disks=1`); } catch (_) { /* refresh reports */ }
  })();
  return { status: 'deleting', message: `Stopping and deleting VM ${vmid}` };
}

const PROVIDER = {
  aws: { test: awsTest, deploy: awsDeploy, refresh: awsRefresh, teardown: awsTeardown },
  proxmox: { test: pveTest, deploy: pveDeploy, refresh: pveRefresh, teardown: pveTeardown },
};

// ---------------------------------------------------------------------------
// validation of user input
// ---------------------------------------------------------------------------

function cleanCreds(kind, b, old) {
  const s = (k) => (typeof b[k] === 'string' ? b[k].trim() : '');
  if (kind === 'aws') {
    const d = { region: s('region') || (old && old.region) || 'us-east-1',
      accessKeyId: s('accessKeyId') || (old && old.accessKeyId), secretAccessKey: s('secretAccessKey') || (old && old.secretAccessKey),
      sessionToken: s('sessionToken') || (b.clearSessionToken ? '' : (old && old.sessionToken) || '') };
    if (!/^[a-z]{2}(-[a-z]+)+-\d$/.test(d.region)) throw new Error('Region looks wrong (e.g. us-east-1)');
    if (!/^(AKIA|ASIA)[A-Z0-9]{12,}$/.test(d.accessKeyId || '')) throw new Error('Access key ID should start with AKIA or ASIA');
    if (!d.secretAccessKey || d.secretAccessKey.length < 20) throw new Error('Secret access key is required');
    return d;
  }
  const d = { url: s('url') || (old && old.url), tokenId: s('tokenId') || (old && old.tokenId), tokenSecret: s('tokenSecret') || (old && old.tokenSecret),
    node: s('node') || (old && old.node), verifyTls: b.verifyTls != null ? !!b.verifyTls : !!(old && old.verifyTls) };
  if (!/^https:\/\/[^\s/]+(:\d+)?\/?$/.test(d.url || '')) throw new Error('Proxmox URL must look like https://pve.lab:8006');
  if (!/^[^@\s]+@[^!\s]+![^\s]+$/.test(d.tokenId || '')) throw new Error('Token ID must look like user@pam!holodeck');
  if (!d.tokenSecret) throw new Error('Token secret is required');
  if (!/^[A-Za-z0-9._-]+$/.test(d.node || '')) throw new Error('Node name is required');
  return d;
}

function cleanParams(lab, raw) {
  const out = {};
  for (const p of lab.params) {
    let v = raw[p.key] == null ? '' : String(raw[p.key]).trim();
    if (!v && p.default) v = p.default;
    if (p.required && !v) throw new Error(`${p.label} is required`);
    if (v && p.options && !p.options.includes(v)) throw new Error(`${p.label}: pick one of ${p.options.join(', ')}`);
    if (v && p.pattern && !new RegExp(p.pattern).test(v)) throw new Error(`${p.label} is not valid`);
    if (p.key === 'allowedCidr' && /^0\.0\.0\.0\/0$/.test(v)) throw new Error('0.0.0.0/0 would expose vulnerable targets to the internet');
    if (v) out[p.key] = v.slice(0, 4000);
  }
  if (lab.validate) lab.validate(out);
  return out;
}

// ---------------------------------------------------------------------------
// HTTP API
// ---------------------------------------------------------------------------

function mount(app, jsonParser, tenancy, onEvent) {
  const W = tenancy.requireWorkspace;
  const T = (req, fn) => tenancy.enterTenant(req, fn);
  const admin = (req, res) => { if (!['owner', 'admin'].includes(req.workspace.role)) { res.status(403).json({ error: 'Workspace owner or admin only' }); return false; } return true; };
  const enabled = (req, res, kind) => { if (!(req.workspace.features || {})[kind]) { res.status(403).json({ error: `${kind} is not enabled for this workspace` }); return false; } return true; };
  const okKind = (req, res) => { if (!KINDS.includes(req.params.kind)) { res.status(404).json({ error: 'Unknown integration' }); return false; } return true; };

  app.get('/api/integrations', W, async (req, res) => {
    const out = {};
    for (const k of KINDS) out[k] = { ...masked(k, await getCreds(req.tenantId, k)), enabled: !!(req.workspace.features || {})[k] };
    res.json(out);
  });

  app.put('/api/integrations/:kind', jsonParser, W, async (req, res) => {
    if (!okKind(req, res) || !admin(req, res) || !enabled(req, res, req.params.kind)) return;
    try {
      const old = await getCreds(req.tenantId, req.params.kind);
      const d = cleanCreds(req.params.kind, req.body || {}, old);
      const t = await PROVIDER[req.params.kind].test(d).catch((e) => ({ ok: false, message: e.message }));
      if (!t.ok) return res.status(400).json({ error: 'Could not sign in: ' + t.message });
      if (t.account) d.account = t.account;
      if (t.version) d.version = t.version;
      await putCreds(req.tenantId, req.params.kind, d);
      if (onEvent) onEvent(req.tenantId, { tool: 'infrastructure', event: `${req.params.kind} integration saved`, detail: t.message, source: req.auth.login });
      res.json({ ...masked(req.params.kind, d), test: t });
    } catch (e) { res.status(400).json({ error: e.message }); }
  });

  app.post('/api/integrations/:kind/test', W, async (req, res) => {
    if (!okKind(req, res)) return;
    const d = await getCreds(req.tenantId, req.params.kind);
    if (!d) return res.json({ ok: false, message: 'Not configured' });
    res.json(await PROVIDER[req.params.kind].test(d).catch((e) => ({ ok: false, message: e.message })));
  });

  app.delete('/api/integrations/:kind', W, async (req, res) => {
    if (!okKind(req, res) || !admin(req, res)) return;
    await delCreds(req.tenantId, req.params.kind);
    res.json({ ok: true });
  });

  // Lab catalog + this host's egress IP (pre-fills the AWS CIDR).
  app.get('/api/labs', W, async (_req, res) => {
    let egress = '';
    try { const r = await fetch('https://checkip.amazonaws.com', { signal: AbortSignal.timeout(4000) }); egress = (await r.text()).trim(); } catch (_) { /* offline */ }
    res.json({ labs: Object.fromEntries(Object.entries(LABS).map(([p, ls]) => [p, ls.map(({ file, ...l }) => l)])), egressIp: /^\d+\.\d+\.\d+\.\d+$/.test(egress) ? egress : '' });
  });

  async function refreshRow(req, dep) {
    if (!['creating', 'deleting', 'ready'].includes(dep.status)) return dep;
    const d = await getCreds(req.tenantId, dep.provider);
    if (!d) return dep;
    const r = await PROVIDER[dep.provider].refresh(d, dep).catch((e) => ({ status: dep.status, message: 'Refresh failed: ' + e.message }));
    if (r.status === dep.status && r.message === dep.message && !r.outputs) return dep;
    const upd = await T(req, (c) => c.query(`UPDATE lab_deployment SET status=$2, message=$3, outputs=COALESCE($4::jsonb, outputs), updated_at=now()
      WHERE id=$1 RETURNING *`, [dep.id, r.status, r.message || null, r.outputs ? JSON.stringify(r.outputs) : null]));
    // A VM the console created becomes a lab host (console key, pinned on first SSH).
    if (r.status === 'ready' && dep.status !== 'ready' && dep.provider === 'proxmox' && (dep.params || {}).registerHost !== 'no' && r.outputs) {
      await labhosts.registerFromDeployment(req.tenantId, dep, r.outputs.publicIp, r.outputs.sshUser || 'holodeck').catch(() => {});
      if (onEvent) onEvent(req.tenantId, { tool: 'infrastructure', event: `Lab host added: ${dep.name}`, detail: `created on Proxmox · ${r.outputs.publicIp}`, source: 'console' });
    }
    if (r.status === 'deleted') await labhosts.unregisterDeployment(req.tenantId, dep.id);
    return upd.rows[0] || dep;
  }

  app.get('/api/labs/deployments', W, async (req, res) => {
    const r = await T(req, (c) => c.query("SELECT * FROM lab_deployment WHERE status <> 'deleted' OR updated_at > now() - interval '1 day' ORDER BY created_at DESC LIMIT 50"));
    const rows = [];
    for (const dep of r.rows) rows.push(await refreshRow(req, dep));
    res.json({ deployments: rows.map(({ params, ...x }) => ({ ...x, params: Object.fromEntries(Object.entries(params || {}).map(([k, v]) => [k, /command|secret|token/i.test(k) ? (v ? 'set' : '') : v])) })) });
  });

  app.post('/api/labs/deploy', jsonParser, W, async (req, res) => {
    const b = req.body || {};
    const lab = LAB_BY_ID[`${b.provider}:${b.template}`];
    if (!lab) return res.status(400).json({ error: 'Unknown lab template' });
    if (!admin(req, res) || !enabled(req, res, lab.provider)) return;
    const d = await getCreds(req.tenantId, lab.provider);
    if (!d) return res.status(400).json({ error: `Connect ${lab.provider === 'aws' ? 'AWS' : 'Proxmox'} first` });
    let params;
    try { params = cleanParams(lab, b.params || {}); } catch (e) { return res.status(400).json({ error: e.message }); }
    const name = String(b.name || lab.name).trim().slice(0, 40) || 'lab';
    const ins = await T(req, (c) => c.query(`INSERT INTO lab_deployment(tenant_id, provider, template, name, params, requested_by)
      VALUES($1,$2,$3,$4,$5,$6) RETURNING *`, [req.tenantId, lab.provider, lab.id, name, JSON.stringify(params), req.auth.login]));
    const dep = ins.rows[0];
    const tenantId = req.tenantId;
    const update = (f) => db.tenantTx(tenantId, (c) => c.query(`UPDATE lab_deployment SET status=COALESCE($2,status), message=COALESCE($3,message),
      external_id=COALESCE($4,external_id), updated_at=now() WHERE id=$1`, [dep.id, f.status || null, f.message || null, f.external_id || null]));
    try {
      const r = await PROVIDER[lab.provider].deploy(d, lab, dep, update);
      await update({ external_id: r.externalId, message: r.message });
      if (onEvent) onEvent(tenantId, { tool: 'infrastructure', event: `Deploying ${lab.name}`, detail: `${lab.provider} · ${name}`, source: req.auth.login });
      res.status(202).json({ id: dep.id });
    } catch (e) {
      await update({ status: 'failed', message: e.message });
      res.status(400).json({ error: e.message, id: dep.id });
    }
  });

  app.delete('/api/labs/deployments/:id', W, async (req, res) => {
    if (!admin(req, res)) return;
    const r = await T(req, (c) => c.query('SELECT * FROM lab_deployment WHERE id=$1', [req.params.id])).catch(() => ({ rowCount: 0 }));
    if (!r.rowCount) return res.status(404).json({ error: 'No such lab' });
    const dep = r.rows[0];
    if (!dep.external_id || dep.status === 'deleted') {
      await T(req, (c) => c.query("UPDATE lab_deployment SET status='deleted', message='Removed', updated_at=now() WHERE id=$1", [dep.id]));
      return res.json({ ok: true });
    }
    const d = await getCreds(req.tenantId, dep.provider);
    if (!d) return res.status(400).json({ error: 'The integration was removed; delete the resources in the provider console' });
    try {
      const t = await PROVIDER[dep.provider].teardown(d, dep);
      await labhosts.unregisterDeployment(req.tenantId, dep.id);
      await T(req, (c) => c.query('UPDATE lab_deployment SET status=$2, message=$3, updated_at=now() WHERE id=$1', [dep.id, t.status, t.message]));
      if (onEvent) onEvent(req.tenantId, { tool: 'infrastructure', event: `Tearing down ${dep.name}`, detail: dep.provider, source: req.auth.login });
      res.json({ ok: true });
    } catch (e) { res.status(400).json({ error: e.message }); }
  });
}

module.exports = { mount, LABS, _internal: { cleanParams, pveVmConfig, LAB_BY_ID } };
