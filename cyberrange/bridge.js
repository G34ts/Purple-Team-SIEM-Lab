'use strict';

/**
 * Purple Team SIEM Lab — AegisCloud Full-Stack CyberRange Application Server
 * ---------------------------------------------------------------------------
 * Wraps the 94-route backend fixture (tests/lab-server.js on 127.0.0.1:8111)
 * with a realistic multi-module SaaS web application frontend (Auth, Document
 * Vault, Directory & Search, Account & Reports, Billing & Cart, Developer API,
 * Admin Console) and structured JSON application audit logging for the
 * dedicated `cyberrange-gateway` Wazuh Agent.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const LAB_PORT = 8111;
const BRIDGE_PORT = Number(process.env.PORT || 8112);
const LAB_ENTRY = process.env.LAB_ENTRY || '/nexus-tests/lab-server.js';
const PUBLIC_DIR = path.join(__dirname, 'public');
const APP_LOG_PATH = process.env.APP_LOG_PATH || '/var/log/cyberrange/app-events.json';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

const ACTIVITY_LOG = [];
const MAX_ACTIVITY = 60;

const DOCUMENTS = [
  { id: 'doc-1', name: 'architecture-overview.png', category: 'Public Media', size: '142 KB', access: 'public', downloadFile: 'banner.png' },
  { id: 'doc-2', name: 'product-roadmap.jpg', category: 'Marketing', size: '318 KB', access: 'public', downloadFile: 'roadmap.jpg' },
  { id: 'doc-3', name: 'q4-board-summary.pdf', category: 'Confidential', size: '84 KB', access: 'restricted', downloadFile: 'secret.pdf' },
  { id: 'doc-4', name: 'invoice-2026.pdf', category: 'Finance', size: '56 KB', access: 'uploads', path: '/uploads/' },
  { id: 'doc-5', name: 'system-readme.txt', category: 'Operations', size: '12 KB', access: 'internal', lfiFile: 'readme.txt' },
];

const PRODUCTS = [
  { sku: 'aegis-pro-seat', name: 'AegisCloud Pro Seat', price: 100, tier: 'Standard', desc: 'Single operator seat with SSO and audit trail.' },
  { sku: 'aegis-siem-pack', name: 'SIEM Connector Pack', price: 100, tier: 'Enterprise', desc: 'Dedicated log forwarder & compliance dashboard.' },
  { sku: 'aegis-vault-tb', name: 'Encrypted Vault 1 TB', price: 100, tier: 'Add-on', desc: 'Managed document storage with key rotation.' },
];

function appendAppEvent(evt) {
  const record = {
    timestamp: new Date().toISOString(),
    log_source: 'cyberrange_app',
    target_app: 'nexus-cyberrange',
    agent_name: 'cyberrange-gateway',
    ...evt,
  };
  ACTIVITY_LOG.unshift(record);
  if (ACTIVITY_LOG.length > MAX_ACTIVITY) ACTIVITY_LOG.length = MAX_ACTIVITY;
  try {
    fs.mkdirSync(path.dirname(APP_LOG_PATH), { recursive: true });
    fs.appendFileSync(APP_LOG_PATH, JSON.stringify(record) + '\n', 'utf8');
  } catch (_) {}
}

function startLabServer() {
  const child = spawn(process.execPath, [LAB_ENTRY, String(LAB_PORT)], {
    stdio: 'inherit',
    env: { ...process.env },
  });
  child.on('exit', (code, sig) => {
    console.error(`[cyberrange] lab-server exited (code=${code}, sig=${sig}), restarting in 2s...`);
    setTimeout(startLabServer, 2000);
  });
  return child;
}

startLabServer();

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
}

function serveStatic(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return sendJson(res, 404, { ok: false, error: 'asset not found' });
  }
  const ext = path.extname(fullPath).toLowerCase();
  const body = fs.readFileSync(fullPath);
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

const APP_SHELL_ROUTES = new Set([
  '/portal',
  '/portal/',
  '/app',
  '/app/',
  '/app/login',
  '/app/files',
  '/app/directory',
  '/app/account',
  '/app/billing',
  '/app/integrations',
  '/app/admin',
  '/app/map',
]);

const server = http.createServer((req, res) => {
  const urlObj = new URL(req.url, 'http://127.0.0.1');
  const pathname = urlObj.pathname;
  const accept = String(req.headers.accept || '');

  // Health endpoint for Docker & gateway checks
  if (pathname === '/cyberrange-health') {
    return sendJson(res, 200, {
      ok: true,
      service: 'nexus-cyberrange',
      app: 'AegisCloud Workspace',
      agent: 'cyberrange-gateway',
      labPort: LAB_PORT,
    });
  }

  // Static frontend assets
  if (req.method === 'GET' && pathname.startsWith('/ui/')) {
    return serveStatic(res, pathname.slice('/ui/'.length));
  }

  // Serve full web app on /portal, /app/*, and on / for HTML browsers
  if (req.method === 'GET' && (APP_SHELL_ROUTES.has(pathname) || (pathname === '/' && accept.includes('text/html')))) {
    return serveStatic(res, 'index.html');
  }

  // Full-stack workspace helper APIs
  if (req.method === 'GET' && pathname === '/app-api/overview') {
    return sendJson(res, 200, {
      ok: true,
      app: 'AegisCloud Enterprise Workspace',
      version: '2.0.0',
      wazuhAgent: 'cyberrange-gateway',
      targetApp: 'nexus-cyberrange',
      documents: DOCUMENTS,
      products: PRODUCTS,
      demoAccounts: [
        { username: 'admin', role: 'Administrator', authType: 'Form /login', hint: 'Standard demo operator account' },
        { username: 'alice', role: 'Standard User', bearer: 'Bearer alice-lab', cookie: 'session=alice', reports: [1, 2] },
        { username: 'bob', role: 'Standard User', bearer: 'Bearer bob-lab', cookie: 'session=bob', reports: [3] },
        { username: 'carol', role: 'Auditor', bearer: 'Bearer carol-lab', cookie: 'session=carol', reports: [] },
      ],
    });
  }

  if (req.method === 'GET' && pathname === '/app-api/activity') {
    return sendJson(res, 200, { ok: true, count: ACTIVITY_LOG.length, events: ACTIVITY_LOG });
  }

  // Record structured audit telemetry for notable workspace interactions
  const startedAt = Date.now();
  const proxyReq = http.request(
    {
      hostname: '127.0.0.1',
      port: LAB_PORT,
      path: req.url,
      method: req.method,
      headers: req.headers,
    },
    (proxyRes) => {
      const status = proxyRes.statusCode || 502;
      if (!pathname.startsWith('/ui/') && pathname !== '/cyberrange-health' && pathname !== '/app-api/activity') {
        appendAppEvent({
          event_type: 'workspace_route',
          http_method: req.method,
          http_path: pathname,
          http_query: urlObj.search ? urlObj.search.slice(1) : '',
          http_status: status,
          duration_ms: Date.now() - startedAt,
          src_ip: req.headers['x-real-ip'] || req.socket.remoteAddress || '127.0.0.1',
          user_agent: String(req.headers['user-agent'] || ''),
        });
      }
      res.writeHead(status, proxyRes.headers);
      proxyRes.pipe(res, { end: true });
    },
  );

  proxyReq.on('error', (err) => {
    if (!res.headersSent) {
      sendJson(res, 502, { ok: false, error: 'cyberrange upstream starting', detail: err.message });
    }
  });

  req.pipe(proxyReq, { end: true });
});

server.listen(BRIDGE_PORT, '0.0.0.0', () => {
  appendAppEvent({ event_type: 'service_start', message: 'AegisCloud CyberRange started', port: BRIDGE_PORT });
  console.log(`[cyberrange] AegisCloud web app listening on 0.0.0.0:${BRIDGE_PORT} -> 127.0.0.1:${LAB_PORT}`);
});
