'use strict';

/**
 * Purple Team SIEM Lab — Kibana Data Views, Saved Searches & Dashboard Provisioner
 * Runs against local Kibana (http://127.0.0.1:5601) with zero manual clicking.
 */

const KIBANA = process.env.KIBANA_URL || 'http://127.0.0.1:5601';
const ES = process.env.ES_URL || 'http://127.0.0.1:9200';
const ELASTIC_USER = process.env.ELASTIC_USER || 'elastic';
const ELASTIC_PASSWORD = process.env.ELASTIC_PASSWORD || 'purplelab123';
const AUTH = 'Basic ' + Buffer.from(`${ELASTIC_USER}:${ELASTIC_PASSWORD}`).toString('base64');
const HDR = { 'Content-Type': 'application/json', 'kbn-xsrf': 'true', Authorization: AUTH };
const ES_HDR = { 'Content-Type': 'application/json', Authorization: AUTH };
const { SECURITY_RULES } = require('./security-rules-catalog');

// Wrap fetch to automatically attach Elastic Basic Auth to local ES & Kibana calls
const _rawFetch = global.fetch;
global.fetch = (url, opts = {}) => {
  const u = String(url);
  if (u.startsWith(ES) || u.startsWith(KIBANA)) {
    const headers = Object.assign({ Authorization: AUTH }, opts.headers || {});
    return _rawFetch(url, { ...opts, headers });
  }
  return _rawFetch(url, opts);
};

async function waitForKibana(maxWaitSec = 180) {
  const start = Date.now();
  while ((Date.now() - start) / 1000 < maxWaitSec) {
    try {
      const r = await fetch(`${KIBANA}/api/status`);
      if (r.ok) {
        const d = await r.json();
        const level = d && d.status && d.status.overall && d.status.overall.level;
        if (level === 'available' || level === 'degraded') {
          console.log(`[setup-kibana] Kibana ready (level=${level})`);
          return true;
        }
      }
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error('Timed out waiting for Kibana at ' + KIBANA);
}

async function ensureIngestPipelines() {
  const wazuhPipeline = {
    description: 'Purple Team Lab — Normalize Wazuh Manager alerts into ECS-compliant fields for Elastic Security & Kibana SIEM',
    processors: [
      {
        remove: {
          field: ['log', 'input', 'ecs', 'host', 'full_log', 'event', 'http', 'threat', 'client'],
          ignore_missing: true,
        },
      },
      {
        script: {
          lang: 'painless',
          source: `
            def rule = ctx.rule instanceof Map ? ctx.rule : [:];
            def data = ctx.data instanceof Map ? ctx.data : [:];
            int lvl = 0;
            if (rule.level != null) {
              try { lvl = Integer.parseInt(rule.level.toString()); } catch (Exception e) { lvl = 0; }
            }
            String sev = lvl >= 11 ? 'CRITICAL' : (lvl >= 9 ? 'HIGH' : (lvl >= 6 ? 'MEDIUM' : (lvl >= 3 ? 'LOW' : 'INFO')));

            String rid = rule.id != null ? rule.id.toString() : '';
            String cat = 'Wazuh Host / Agent';
            if (rid == '100102') cat = 'SQL Injection';
            else if (rid == '100103') cat = 'LFI / Path Traversal';
            else if (rid == '100104') cat = 'XSS / Script Injection';
            else if (rid == '100105' || rid == '100106') cat = 'Auth Brute Force';
            else if (rid == '100107' || rid == '100108') cat = 'BOLA / Access Control';
            else if (rid == '100109' || rid == '100110') cat = 'Recon / 404 Scan';
            else if (rid == '100111') cat = 'HTTP 500 Server Fault';
            else if (rid == '100112') cat = 'SSTI / CMDi / Prototype';
            else if (rid == '100113') cat = 'Upload / Parser Probe';
            else if (rid == '100114') cat = 'SSRF / Open Redirect';
            else if (rid == '100115') cat = 'NoSQL Injection';
            else if (rid == '100116' || rid == '100137') cat = 'Exposed Secrets / Debug';
            else if (rid == '100117') cat = 'Scanner Fingerprint';
            else if (rid == '100118' || rid == '100119' || rid == '100120') cat = '403 / WAF Bypass';
            else if (rid == '100121') cat = 'Next.js Middleware Bypass';
            else if (rid == '100122') cat = 'JWT Tampering';
            else if (rid == '100123') cat = 'GraphQL Abuse';
            else if (rid == '100124') cat = 'XXE Injection';
            else if (rid == '100125' || rid == '100126') cat = 'JNDI / Deserialization';
            else if (rid == '100127') cat = 'CRLF Injection';
            else if (rid == '100128' || rid == '100129') cat = 'Host / Cache Poisoning';
            else if (rid == '100130') cat = 'Web Cache Deception';
            else if (rid == '100131') cat = 'CORS Origin Probe';
            else if (rid == '100132' || rid == '100133') cat = 'Method Tamper / BFLA';
            else if (rid == '100134') cat = 'HTTP Request Smuggling';
            else if (rid == '100135') cat = 'Request Body Injection';
            else if (rid == '100136') cat = 'Mass Assignment / Logic';
            else if (rid == '100138') cat = 'OAuth / Path Normalization';
            else if (rid == '100139' || rid == '100140') cat = 'Race Condition Burst';
            else if (rid == '100141' || rid == '100142') cat = 'HPP / JSON Duplicate Key';
            else if (rid == '100143') cat = 'API Version Drift';
            else if (rid == '100144') cat = 'Content-Type Expr Injection';
            else if (rid == '100145') cat = 'RPC / Binary Deserialization';
            else if (rid == '100146') cat = 'CVE / Framework Sweep';
            else if (rid == '100147') cat = 'Unexpected Basic Auth';
            else if (rid == '100148') cat = 'XML / SOAP Probe';
            else if (rid == '100149' || rid == '100150') cat = 'Malformed HTTP 400 Fuzz';
            else if (rid == '100151' || rid == '100152') cat = 'Scanner 499/502 Surge';
            else if (rid == '100101') cat = 'Gateway HTTP Event';

            String mitreId = '-';
            if (rule.mitre instanceof Map && rule.mitre.id != null) {
              if (rule.mitre.id instanceof List && rule.mitre.id.size() > 0) {
                mitreId = String.join(', ', rule.mitre.id);
              } else {
                mitreId = rule.mitre.id.toString();
              }
            }

            String method = data.http_method != null ? data.http_method.toString() : '';
            String path = data.http_path != null ? data.http_path.toString() : '';
            String queryStr = data.http_query != null ? data.http_query.toString() : '';
            String uri = data.request_uri != null ? data.request_uri.toString() : path;
            String reqBody = data.req_body != null ? data.req_body.toString() : '';
            String contentType = data.content_type != null ? data.content_type.toString() : '';
            String xMid = data.x_middleware_subrequest != null ? data.x_middleware_subrequest.toString() : '';
            String xOrig = data.x_original_url != null ? data.x_original_url.toString() : '';
            String xRew = data.x_rewrite_url != null ? data.x_rewrite_url.toString() : '';
            String xFwdHost = data.x_forwarded_host != null ? data.x_forwarded_host.toString() : '';
            String xMeth = data.x_method_override != null ? data.x_method_override.toString() : '';
            String originHdr = data.origin != null ? data.origin.toString() : '';
            String jwtProbe = data.jwt_probe != null ? data.jwt_probe.toString() : '';
            String statusStr = data.http_status != null ? data.http_status.toString() : '';
            String srcIp = data.src_ip != null ? data.src_ip.toString() : (ctx.agent instanceof Map && ctx.agent.ip != null ? ctx.agent.ip.toString() : '127.0.0.1');
            String ua = data.user_agent != null ? data.user_agent.toString() : '';
            String uaLow = ua.toLowerCase();

            // Build unified human-readable payload field showing what triggered the alert
            String payload = '';
            String ctLow = contentType.toLowerCase();
            if (xMid.length() > 0) payload = 'HEADER X-Middleware-Subrequest: ' + xMid;
            else if (xOrig.length() > 0) payload = 'HEADER X-Original-URL: ' + xOrig;
            else if (xRew.length() > 0) payload = 'HEADER X-Rewrite-URL: ' + xRew;
            else if (ctLow.contains('%{') || ctLow.contains('ognl') || ctLow.contains('hessian') || ctLow.contains('gwt-rpc') || ctLow.contains('xml') || ctLow.contains('octet-stream')) payload = 'HEADER Content-Type: ' + contentType;
            else if (reqBody.length() > 0) payload = 'BODY: ' + reqBody;
            else if (xFwdHost.length() > 0) payload = 'HEADER X-Forwarded-Host: ' + xFwdHost;
            else if (xMeth.length() > 0) payload = 'HEADER X-Method-Override: ' + xMeth;
            else if (jwtProbe == 'jwt_alg_none' || jwtProbe == 'jwt_header_tamper' || jwtProbe == 'basic') payload = 'AUTH: ' + jwtProbe;
            else if (originHdr.length() > 0 && !originHdr.contains('127.0.0.1') && !originHdr.contains('localhost')) payload = 'HEADER Origin: ' + originHdr;
            else if (queryStr.length() > 0) payload = 'QUERY: ' + queryStr;
            else if (uri.length() > 0) payload = 'URI: ' + uri;
            if (payload.length() > 900) payload = payload.substring(0, 900) + '...';

            String tool = 'System / Internal';
            if (uaLow.contains('purplelab-telemetry-verifier')) tool = 'Pipeline Verifier';
            else if (uaLow.contains('nuclei')) tool = 'Nuclei';
            else if (uaLow.contains('ffuf')) tool = 'ffuf';
            else if (uaLow.contains('sqlmap')) tool = 'SQLMap';
            else if (uaLow.contains('dalfox')) tool = 'Dalfox';
            else if (uaLow.contains('httpx')) tool = 'httpx';
            else if (uaLow.contains('bbot')) tool = 'BBOT';
            else if (uaLow.contains('playwright')) tool = 'Playwright';
            else if (uaLow.contains('artex')) tool = 'ARTEX';
            else if (uaLow.contains('nexus')) tool = 'Nexus-Bounty';
            else if (uaLow.contains('curl')) tool = 'curl';
            else if (uaLow.contains('python')) tool = 'Python HTTP';
            else if (uaLow.contains('node') || uaLow.contains('undici')) tool = 'Node.js';
            else if (uaLow.contains('edg/')) tool = 'Browser (Edge)';
            else if (uaLow.contains('chrome/')) tool = 'Browser (Chrome)';
            else if (uaLow.contains('firefox/')) tool = 'Browser (Firefox)';
            else if (ua.length() > 0) tool = 'HTTP Client';

            String summary;
            if (method.length() > 0 && path.length() > 0) {
              String tag = mitreId != '-' ? (sev + ' | ' + mitreId) : sev;
              summary = '[' + tag + '] ' + cat + ' — ' + method + ' ' + path + (statusStr.length() > 0 ? ' (' + statusStr + ')' : '');
            } else {
              String desc = rule.description != null ? rule.description.toString() : 'Wazuh event';
              summary = '[' + sev + '] ' + desc;
            }

            // Standard ECS fields (100% compatible with .internal.alerts-security.alerts-default-*)
            ctx.event = [
              'kind': 'alert',
              'category': ['web', 'intrusion_detection'],
              'module': 'wazuh',
              'dataset': 'wazuh.alerts',
              'severity': lvl
            ];
            ctx.host = ['name': (ctx.agent instanceof Map && ctx.agent.name != null ? ctx.agent.name.toString() : 'juice-shop-gateway')];
            ctx.source = ['ip': srcIp];
            ctx.message = summary;
            if (ua.length() > 0) {
              ctx.user_agent = ['original': ua];
            }
            String httpSummary = '';
            if (method.length() > 0) {
              int stNum = 0;
              try { stNum = Integer.parseInt(statusStr); } catch (Exception e) { stNum = 0; }
              def httpReq = ['method': method];
              if (contentType.length() > 0) httpReq['mime_type'] = contentType;
              if (reqBody.length() > 0) httpReq['body'] = ['content': reqBody];
              ctx.http = [
                'request': httpReq,
                'response': ['status_code': stNum]
              ];
              def urlObj = ['path': path, 'original': uri];
              if (queryStr.length() > 0) urlObj['query'] = queryStr;
              ctx.url = urlObj;
              httpSummary = method + ' ' + path + ' -> ' + statusStr;
            }

            // Purple Lab human-friendly SIEM fields (never collide with ECS types)
            ctx.purple = [
              'severity': sev,
              'level': lvl,
              'category': cat,
              'mitre_id': mitreId,
              'rule_id': rid,
              'summary': summary,
              'payload': payload,
              'tool': tool,
              'http_summary': httpSummary
            ];
          `,
        },
      },
    ],
  };

  const gatewayPipeline = {
    description: 'Purple Team Lab — Normalize Nginx JSON Gateway logs into ECS-compliant HTTP telemetry',
    processors: [
      {
        remove: {
          field: ['log', 'input', 'ecs', 'host', 'agent', 'http', 'url', 'client'],
          ignore_missing: true,
        },
      },
      {
        script: {
          lang: 'painless',
          source: `
            int st = 0;
            if (ctx.http_status != null) {
              try { st = Integer.parseInt(ctx.http_status.toString()); } catch (Exception e) { st = 0; }
            }
            String stClass = st >= 500 ? '5xx Server Error' : (st >= 400 ? '4xx Client Error' : (st >= 300 ? '3xx Redirect' : (st >= 200 ? '2xx OK' : 'Other')));

            int latMs = 0;
            if (ctx.request_time != null) {
              try { latMs = (int) Math.round(Double.parseDouble(ctx.request_time.toString()) * 1000.0); } catch (Exception e) { latMs = 0; }
            }

            String method = ctx.http_method != null ? ctx.http_method.toString() : 'GET';
            String path = ctx.http_path != null ? ctx.http_path.toString() : '/';
            String queryStr = ctx.http_query != null ? ctx.http_query.toString() : '';
            String uri = ctx.request_uri != null ? ctx.request_uri.toString() : path;
            String reqBody = ctx.req_body != null ? ctx.req_body.toString() : '';
            String contentType = ctx.content_type != null ? ctx.content_type.toString() : '';
            String xMid = ctx.x_middleware_subrequest != null ? ctx.x_middleware_subrequest.toString() : '';
            String xOrig = ctx.x_original_url != null ? ctx.x_original_url.toString() : '';
            String xRew = ctx.x_rewrite_url != null ? ctx.x_rewrite_url.toString() : '';
            String xFwdHost = ctx.x_forwarded_host != null ? ctx.x_forwarded_host.toString() : '';
            String xMeth = ctx.x_method_override != null ? ctx.x_method_override.toString() : '';
            String originHdr = ctx.origin != null ? ctx.origin.toString() : '';
            String jwtProbe = ctx.jwt_probe != null ? ctx.jwt_probe.toString() : '';
            String srcIp = ctx.src_ip != null ? ctx.src_ip.toString() : '127.0.0.1';
            String pLow = path.toLowerCase();

            String payload = '';
            String ctLow = contentType.toLowerCase();
            if (xMid.length() > 0) payload = 'HEADER X-Middleware-Subrequest: ' + xMid;
            else if (xOrig.length() > 0) payload = 'HEADER X-Original-URL: ' + xOrig;
            else if (xRew.length() > 0) payload = 'HEADER X-Rewrite-URL: ' + xRew;
            else if (ctLow.contains('%{') || ctLow.contains('ognl') || ctLow.contains('hessian') || ctLow.contains('gwt-rpc') || ctLow.contains('xml') || ctLow.contains('octet-stream')) payload = 'HEADER Content-Type: ' + contentType;
            else if (reqBody.length() > 0) payload = 'BODY: ' + reqBody;
            else if (xFwdHost.length() > 0) payload = 'HEADER X-Forwarded-Host: ' + xFwdHost;
            else if (xMeth.length() > 0) payload = 'HEADER X-Method-Override: ' + xMeth;
            else if (jwtProbe == 'jwt_alg_none' || jwtProbe == 'jwt_header_tamper' || jwtProbe == 'basic') payload = 'AUTH: ' + jwtProbe;
            else if (originHdr.length() > 0 && !originHdr.contains('127.0.0.1') && !originHdr.contains('localhost')) payload = 'HEADER Origin: ' + originHdr;
            else if (queryStr.length() > 0) payload = 'QUERY: ' + queryStr;
            else if (uri.length() > 0) payload = 'URI: ' + uri;
            if (payload.length() > 900) payload = payload.substring(0, 900) + '...';

            String grp = 'Frontend / SPA';
            if (pLow.startsWith('/rest/user/')) grp = 'Auth / Account';
            else if (pLow.startsWith('/rest/admin') || pLow.startsWith('/administration')) grp = 'Admin';
            else if (pLow.startsWith('/rest/basket') || pLow.startsWith('/api/basket')) grp = 'Basket / BOLA';
            else if (pLow.startsWith('/rest/products') || pLow.startsWith('/api/products')) grp = 'Products / Search';
            else if (pLow.startsWith('/ftp') || pLow.startsWith('/encryptionkeys') || pLow.startsWith('/support/logs')) grp = 'Files / Sensitive';
            else if (pLow.startsWith('/file-upload') || pLow.startsWith('/profile/image')) grp = 'Uploads / Profile';
            else if (pLow.startsWith('/redirect') || pLow.startsWith('/oauth')) grp = 'Redirects / OAuth';
            else if (pLow.startsWith('/graphql')) grp = 'GraphQL';
            else if (pLow.startsWith('/api/users') || pLow.startsWith('/api/security') || pLow.startsWith('/api/cards')) grp = 'Users / Sensitive API';
            else if (pLow.startsWith('/metrics') || pLow.startsWith('/api-docs') || pLow.startsWith('/swagger')) grp = 'Metrics / Docs';
            else if (pLow.startsWith('/socket.io') || pLow.startsWith('/assets/')) grp = 'Assets / Socket';
            else if (pLow.startsWith('/api/') || pLow.startsWith('/rest/') || pLow.startsWith('/b2b/')) grp = 'API / REST';

            String ua = '';
            if (ctx.user_agent instanceof Map && ctx.user_agent.original != null) {
              ua = ctx.user_agent.original.toString();
            } else if (ctx.user_agent != null) {
              ua = ctx.user_agent.toString();
            }
            ctx.remove('user_agent');
            String uaLow = ua.toLowerCase();
            String tool = 'HTTP Client';
            if (uaLow.contains('purplelab-telemetry-verifier')) tool = 'Pipeline Verifier';
            else if (uaLow.contains('nuclei')) tool = 'Nuclei';
            else if (uaLow.contains('ffuf')) tool = 'ffuf';
            else if (uaLow.contains('sqlmap')) tool = 'SQLMap';
            else if (uaLow.contains('dalfox')) tool = 'Dalfox';
            else if (uaLow.contains('httpx')) tool = 'httpx';
            else if (uaLow.contains('bbot')) tool = 'BBOT';
            else if (uaLow.contains('playwright')) tool = 'Playwright';
            else if (uaLow.contains('artex')) tool = 'ARTEX';
            else if (uaLow.contains('nexus')) tool = 'Nexus-Bounty';
            else if (uaLow.contains('curl')) tool = 'curl';
            else if (uaLow.contains('python')) tool = 'Python HTTP';
            else if (uaLow.contains('node') || uaLow.contains('undici')) tool = 'Node.js';
            else if (uaLow.contains('edg/')) tool = 'Browser (Edge)';
            else if (uaLow.contains('chrome/')) tool = 'Browser (Chrome)';
            else if (uaLow.contains('firefox/')) tool = 'Browser (Firefox)';

            String httpSummary = method + ' ' + path + ' -> ' + st + ' (' + latMs + 'ms)';

            ctx.event = [
              'kind': 'event',
              'category': ['web'],
              'module': 'nginx',
              'dataset': 'gateway.http'
            ];
            ctx.host = ['name': 'juice-shop-gateway'];
            ctx.source = ['ip': srcIp];
            def httpReq = ['method': method];
            if (contentType.length() > 0) httpReq['mime_type'] = contentType;
            if (reqBody.length() > 0) httpReq['body'] = ['content': reqBody];
            ctx.http = [
              'request': httpReq,
              'response': ['status_code': st]
            ];
            def urlObj = ['path': path, 'original': uri];
            if (queryStr.length() > 0) urlObj['query'] = queryStr;
            ctx.url = urlObj;
            if (ua.length() > 0) {
              ctx.user_agent = ['original': ua];
            }
            ctx.message = httpSummary;
            ctx.purple = [
              'status_class': stClass,
              'latency_ms': latMs,
              'http_summary': httpSummary,
              'payload': payload,
              'endpoint_group': grp,
              'tool': tool
            ];
          `,
        },
      },
    ],
  };

  const r1 = await fetch(`${ES}/_ingest/pipeline/purple-lab-wazuh-parser`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(wazuhPipeline),
  });
  console.log('[setup-kibana] ES ingest pipeline purple-lab-wazuh-parser:', r1.status);
  if (!r1.ok) console.warn(await r1.text());

  const r2 = await fetch(`${ES}/_ingest/pipeline/purple-lab-gateway-parser`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(gatewayPipeline),
  });
  console.log('[setup-kibana] ES ingest pipeline purple-lab-gateway-parser:', r2.status);
  if (!r2.ok) console.warn(await r2.text());
}

async function ensureIndexTemplate() {
  await ensureIngestPipelines();

  const body = {
    index_patterns: ['wazuh-alerts-*'],
    priority: 200,
    template: {
      settings: {
        number_of_shards: 1,
        number_of_replicas: 0,
        default_pipeline: 'purple-lab-wazuh-parser',
      },
      mappings: {
        properties: {
          '@timestamp': { type: 'date' },
          message: { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 256 } } },
          'event.kind': { type: 'keyword' },
          'event.category': { type: 'keyword' },
          'event.module': { type: 'keyword' },
          'event.dataset': { type: 'keyword' },
          'event.severity': { type: 'long' },
          'host.name': { type: 'keyword' },
          'source.ip': { type: 'ip', ignore_malformed: true },
          'http.request.method': { type: 'keyword' },
          'http.request.mime_type': { type: 'keyword', ignore_above: 512 },
          'http.request.body.content': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'http.response.status_code': { type: 'long' },
          'url.path': { type: 'keyword' },
          'url.query': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'url.original': { type: 'keyword', ignore_above: 1024 },
          'user_agent.original': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 256 } } },
          'purple.severity': { type: 'keyword' },
          'purple.level': { type: 'integer' },
          'purple.category': { type: 'keyword' },
          'purple.mitre_id': { type: 'keyword' },
          'purple.rule_id': { type: 'keyword' },
          'purple.summary': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 256 } } },
          'purple.payload': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'purple.tool': { type: 'keyword' },
          'purple.http_summary': { type: 'keyword' },
          'rule.id': { type: 'keyword' },
          'rule.level': { type: 'integer' },
          'rule.description': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 256 } } },
          'rule.groups': { type: 'keyword' },
          'rule.mitre.id': { type: 'keyword' },
          'rule.mitre.technique': { type: 'keyword' },
          'rule.mitre.tactic': { type: 'keyword' },
          'agent.name': { type: 'keyword' },
          'agent.id': { type: 'keyword' },
          'data.src_ip': { type: 'keyword' },
          'data.http_method': { type: 'keyword' },
          'data.http_path': { type: 'keyword' },
          'data.http_query': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'data.request_uri': { type: 'keyword', ignore_above: 1024 },
          'data.http_status': { type: 'keyword' },
          'data.content_type': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 512 } } },
          'data.target_app': { type: 'keyword' },
          'data.req_body': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'data.jwt_probe': { type: 'keyword' },
          'data.x_middleware_subrequest': { type: 'keyword' },
          'data.x_original_url': { type: 'keyword' },
          'data.x_rewrite_url': { type: 'keyword' },
          'data.x_forwarded_host': { type: 'keyword' },
          'data.x_method_override': { type: 'keyword' },
          'data.origin': { type: 'keyword' },
        },
      },
    },
  };
  const r = await fetch(`${ES}/_index_template/purple-lab-wazuh-alerts`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  console.log('[setup-kibana] ES index template wazuh-alerts-*:', r.status);

  const gwBody = {
    index_patterns: ['gateway-http-*'],
    priority: 200,
    template: {
      settings: {
        number_of_shards: 1,
        number_of_replicas: 0,
        default_pipeline: 'purple-lab-gateway-parser',
      },
      mappings: {
        properties: {
          '@timestamp': { type: 'date' },
          message: { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 256 } } },
          'event.kind': { type: 'keyword' },
          'event.category': { type: 'keyword' },
          'event.module': { type: 'keyword' },
          'event.dataset': { type: 'keyword' },
          'host.name': { type: 'keyword' },
          'source.ip': { type: 'ip', ignore_malformed: true },
          'http.request.method': { type: 'keyword' },
          'http.request.mime_type': { type: 'keyword', ignore_above: 512 },
          'http.request.body.content': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'http.response.status_code': { type: 'long' },
          'url.path': { type: 'keyword' },
          'url.query': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'url.original': { type: 'keyword', ignore_above: 1024 },
          'user_agent.original': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 256 } } },
          'purple.status_class': { type: 'keyword' },
          'purple.latency_ms': { type: 'integer' },
          'purple.http_summary': { type: 'keyword' },
          'purple.payload': { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
          'purple.endpoint_group': { type: 'keyword' },
          'purple.tool': { type: 'keyword' },
          log_source: { type: 'keyword' },
          target_app: { type: 'keyword' },
          src_ip: { type: 'keyword' },
          http_method: { type: 'keyword' },
          http_path: { type: 'keyword' },
          request_uri: { type: 'keyword', ignore_above: 1024 },
          http_status: { type: 'integer' },
          bytes_sent: { type: 'long' },
          request_time: { type: 'float' },
          auth_present: { type: 'keyword' },
          jwt_probe: { type: 'keyword' },
          req_host: { type: 'keyword' },
          x_forwarded_host: { type: 'keyword' },
          x_forwarded_for: { type: 'keyword' },
          x_original_url: { type: 'keyword' },
          x_rewrite_url: { type: 'keyword' },
          x_custom_ip_auth: { type: 'keyword' },
          x_middleware_subrequest: { type: 'keyword' },
          x_method_override: { type: 'keyword' },
          origin: { type: 'keyword' },
          content_type: { type: 'keyword' },
          transfer_encoding: { type: 'keyword' },
          req_body: { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 1024 } } },
        },
      },
    },
  };
  const r2 = await fetch(`${ES}/_index_template/purple-lab-gateway-http`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(gwBody),
  });
  console.log('[setup-kibana] ES index template gateway-http-*:', r2.status);

  // Migrate any existing daily indices whose old mappings conflict with ECS (e.g. event.severity as text)
  async function migrateIfLegacy(pattern, pipeline, legacyField, expectedType) {
    const rIdx = await fetch(`${ES}/${pattern}/_mapping/field/${legacyField}`).catch(() => null);
    if (!rIdx || !rIdx.ok) return;
    const data = await rIdx.json();
    for (const [idxName, info] of Object.entries(data)) {
      const m = info && info.mappings && info.mappings[legacyField] && info.mappings[legacyField].mapping;
      const leaf = m ? Object.values(m)[0] : null;
      if (leaf && leaf.type && leaf.type !== expectedType) {
        const tmp = `${idxName}-ecs-mig`;
        console.log(`[setup-kibana] Migrating ${idxName} (${legacyField}: ${leaf.type} -> ${expectedType})...`);
        await fetch(`${ES}/${tmp}`, { method: 'DELETE' }).catch(() => {});
        await fetch(`${ES}/_reindex?wait_for_completion=true&refresh=true`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ source: { index: idxName }, dest: { index: tmp, pipeline } }),
        });
        await fetch(`${ES}/${idxName}`, { method: 'DELETE' });
        await fetch(`${ES}/_reindex?wait_for_completion=true&refresh=true`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ source: { index: tmp }, dest: { index: idxName, pipeline } }),
        });
        await fetch(`${ES}/${tmp}`, { method: 'DELETE' }).catch(() => {});
        console.log(`[setup-kibana] Migrated ${idxName} to ECS-compliant mappings.`);
      }
    }
  }
  await migrateIfLegacy('wazuh-alerts-*', 'purple-lab-wazuh-parser', 'event.severity', 'long');
  await migrateIfLegacy('gateway-http-*', 'purple-lab-gateway-parser', 'http.summary', '__absent__');

  // Attach default pipelines & 0 replicas to any already-created indices today
  await fetch(`${ES}/wazuh-alerts-*/_settings`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ index: { number_of_replicas: 0, default_pipeline: 'purple-lab-wazuh-parser' } }),
  }).catch(() => {});
  await fetch(`${ES}/gateway-http-*/_settings`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ index: { number_of_replicas: 0, default_pipeline: 'purple-lab-gateway-parser' } }),
  }).catch(() => {});

  // Backfill already-indexed docs so existing rows immediately render purple.payload & ECS fields
  const u1 = await fetch(`${ES}/wazuh-alerts-*/_update_by_query?pipeline=purple-lab-wazuh-parser&conflicts=proceed&refresh=true`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: { bool: { must_not: { exists: { field: 'purple.payload' } } } } }),
  }).catch(() => null);
  if (u1 && u1.ok) {
    const d1 = await u1.json();
    console.log('[setup-kibana] Backfilled ECS + payload fields on wazuh-alerts-*:', d1.updated || 0);
  }
  const u2 = await fetch(`${ES}/gateway-http-*/_update_by_query?pipeline=purple-lab-gateway-parser&conflicts=proceed&refresh=true`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: { bool: { must_not: { exists: { field: 'purple.payload' } } } } }),
  }).catch(() => null);
  if (u2 && u2.ok) {
    const d2 = await u2.json();
    console.log('[setup-kibana] Backfilled ECS + payload fields on gateway-http-*:', d2.updated || 0);
  }
}

async function upsertDataView(id, title, name) {
  const r = await fetch(`${KIBANA}/api/data_views/data_view`, {
    method: 'POST',
    headers: HDR,
    body: JSON.stringify({
      override: true,
      data_view: { id, title, name, timeFieldName: '@timestamp' },
    }),
  });
  const text = await r.text();
  if (r.ok || r.status === 409) {
    console.log(`[setup-kibana] Data View ${title} (${id}): OK (${r.status})`);
  } else {
    console.warn(`[setup-kibana] Data View ${title} warning (${r.status}):`, text.slice(0, 200));
  }
}

async function upsertSavedObject(type, id, attributes, references = []) {
  const r = await fetch(`${KIBANA}/api/saved_objects/${type}/${encodeURIComponent(id)}?overwrite=true`, {
    method: 'POST',
    headers: HDR,
    body: JSON.stringify({ attributes, references }),
  });
  if (!r.ok) {
    const t = await r.text();
    console.warn(`[setup-kibana] Saved object ${type}/${id} warning (${r.status}):`, t.slice(0, 200));
  } else {
    console.log(`[setup-kibana] Saved object ${type}/${id}: OK`);
  }
}

async function upsertAlertRule(existingByName, def) {
  const existing = existingByName.get(def.name);
  if (existing) {
    const r = await fetch(`${KIBANA}/api/alerting/rule/${encodeURIComponent(existing.id)}`, {
      method: 'PUT',
      headers: HDR,
      body: JSON.stringify({
        name: def.name,
        tags: def.tags || [],
        schedule: def.schedule,
        params: def.params,
        actions: def.actions || [],
        throttle: def.throttle || null,
        notify_when: def.notify_when || 'onActionGroupChange',
      }),
    });
    if (r.ok) {
      console.log(`[setup-kibana] Alert rule updated: ${def.name}`);
      return existing.id;
    }
    const txt = await r.text();
    console.warn(`[setup-kibana] Alert rule update warning (${def.name}, ${r.status}):`, txt.slice(0, 220));
    return existing.id;
  }

  const r = await fetch(`${KIBANA}/api/alerting/rule`, {
    method: 'POST',
    headers: HDR,
    body: JSON.stringify(def),
  });
  const txt = await r.text();
  if (r.ok) {
    const d = JSON.parse(txt);
    console.log(`[setup-kibana] Alert rule created: ${def.name} (${d.id})`);
    return d.id;
  }
  console.warn(`[setup-kibana] Alert rule create warning (${def.name}, ${r.status}):`, txt.slice(0, 220));
  return null;
}

async function provisionAlertRules() {
  // Fetch existing rules to keep provisioning 100% idempotent
  const existingByName = new Map();
  try {
    const r = await fetch(`${KIBANA}/api/alerting/rules/_find?per_page=100`, { headers: HDR });
    if (r.ok) {
      const d = await r.json();
      for (const rule of d.data || []) existingByName.set(rule.name, rule);
    }
  } catch (_) {}

  // Observability Log Threshold Rules -> appear live in Kibana Observability -> Alerts (/app/observability/alerts)
  const observabilityRules = [
    {
      name: '[Purple Lab] High-Severity Wazuh Alert Stream (Level >= 8)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'observability', 'wazuh', 'high'],
      params: {
        criteria: [{ field: 'rule.level', comparator: 'more than or equals', value: 8 }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] SQL Injection Pattern Detected (T1190)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1190', 'sqli', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100102' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Path Traversal / Sensitive File Access (T1190, T1083)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1083', 'traversal', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100103' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Client-Side Script Injection / XSS Pattern (T1059.007)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1059.007', 'xss', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100104' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Auth Brute-Force Burst (T1110)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1110', 'brute-force', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100106' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] BOLA / Unauthorized API Probing Burst (T1078, T1530)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1078', 'bola', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100108' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Automated 404 Recon Scanner Burst (T1595.002)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1595.002', 'recon', 'medium'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100110' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Server-Side HTTP 500 REST Fault (T1190)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1190', 'http-500', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100111' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Template / Command / Prototype Anomaly (T1190, T1059)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1059', 'rce-indicator', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100112' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Monitored Upload / Parser Submission (T1190, T1505.003)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1505.003', 'upload', 'medium'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100113' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Redirect / SSRF Target URL Probe (T1190, T1090)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1090', 'ssrf-redirect', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100114' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] NoSQL Operator Syntax Anomaly (T1190)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1190', 'nosql', 'high'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100115' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Sensitive Admin / Metrics / Reset Route Access (T1552)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1552', 'sensitive-endpoint', 'medium'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100116' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
    {
      name: '[Purple Lab] Automated Security Scanner User-Agent Detected (T1595.002)',
      rule_type_id: 'logs.alert.document.count',
      consumer: 'logs',
      schedule: { interval: '1m' },
      tags: ['purple-lab', 'mitre:T1595.002', 'scanner-ua', 'medium'],
      params: {
        criteria: [{ field: 'rule.id', comparator: 'equals', value: '100117' }],
        count: { comparator: 'more than or equals', value: 1 },
        timeSize: 5,
        timeUnit: 'm',
        logView: { type: 'log-view-reference', logViewId: 'default' },
      },
      actions: [],
    },
  ];

  // Elastic Stack Monitoring Health Rules -> appear in Stack Monitoring (/app/monitoring) & Stack Management -> Rules
  const stackHealthRules = [
    {
      name: '[Stack Health] Elasticsearch Cluster Health Degradation',
      rule_type_id: 'monitoring_alert_cluster_health',
      consumer: 'monitoring',
      schedule: { interval: '1m' },
      tags: ['stack-monitoring', 'health', 'elasticsearch'],
      params: {},
      actions: [],
    },
    {
      name: '[Stack Health] Elasticsearch JVM Memory Usage Pressure',
      rule_type_id: 'monitoring_alert_jvm_memory_usage',
      consumer: 'monitoring',
      schedule: { interval: '1m' },
      tags: ['stack-monitoring', 'health', 'jvm'],
      params: { threshold: 85, duration: '5m' },
      actions: [],
    },
    {
      name: '[Stack Health] Elastic Node CPU Usage Threshold',
      rule_type_id: 'monitoring_alert_cpu_usage',
      consumer: 'monitoring',
      schedule: { interval: '1m' },
      tags: ['stack-monitoring', 'health', 'cpu'],
      params: { threshold: 85, duration: '5m' },
      actions: [],
    },
    {
      name: '[Stack Health] Elastic Disk Usage Threshold',
      rule_type_id: 'monitoring_alert_disk_usage',
      consumer: 'monitoring',
      schedule: { interval: '1m' },
      tags: ['stack-monitoring', 'health', 'disk'],
      params: { threshold: 80, duration: '5m' },
      actions: [],
    },
    {
      name: '[Stack Health] Missing Stack Monitoring Data',
      rule_type_id: 'monitoring_alert_missing_monitoring_data',
      consumer: 'monitoring',
      schedule: { interval: '1m' },
      tags: ['stack-monitoring', 'health', 'availability'],
      params: { duration: '15m', limit: '1d' },
      actions: [],
    },
  ];

  for (const def of [...observabilityRules, ...stackHealthRules]) {
    await upsertAlertRule(existingByName, def);
  }
}

async function configureSecuritySolution() {
  // Ensure Elastic Security Solution queries wazuh-alerts-* and gateway-http-* natively
  const r = await fetch(`${KIBANA}/api/kibana/settings`, {
    method: 'POST',
    headers: HDR,
    body: JSON.stringify({
      changes: {
        'securitySolution:defaultIndex': [
          'wazuh-alerts-*',
          'gateway-http-*',
          'logs-*',
          'filebeat-*',
          'auditbeat-*',
          'packetbeat-*',
          'winlogbeat-*',
        ],
      },
    }),
  });
  console.log('[setup-kibana] Elastic Security defaultIndex configured:', r.status);
  if (!r.ok) console.warn(await r.text());
}

async function provisionSecurityDetectionRules() {
  let created = 0;
  let updated = 0;
  let unchanged = 0;
  let failed = 0;

  for (const rule of SECURITY_RULES) {
    const check = await fetch(`${KIBANA}/api/detection_engine/rules?rule_id=${encodeURIComponent(rule.rule_id)}`, {
      headers: HDR,
    });
    if (check.ok) {
      const existing = await check.json();
      const same =
        existing.enabled === rule.enabled &&
        existing.query === rule.query &&
        existing.severity === rule.severity &&
        existing.name === rule.name &&
        JSON.stringify(existing.index || []) === JSON.stringify(rule.index || []) &&
        existing.execution_summary?.last_execution?.status === 'succeeded';
      if (same) {
        unchanged += 1;
        continue;
      }
      await fetch(`${KIBANA}/api/detection_engine/rules?rule_id=${encodeURIComponent(rule.rule_id)}`, {
        method: 'DELETE',
        headers: HDR,
      });
      const r = await fetch(`${KIBANA}/api/detection_engine/rules`, {
        method: 'POST',
        headers: HDR,
        body: JSON.stringify(rule),
      });
      if (r.ok) {
        updated += 1;
      } else {
        failed += 1;
        console.warn(`[setup-kibana] Security rule update failed (${rule.rule_id}, ${r.status}):`, (await r.text()).slice(0, 220));
      }
    } else {
      const r = await fetch(`${KIBANA}/api/detection_engine/rules`, {
        method: 'POST',
        headers: HDR,
        body: JSON.stringify(rule),
      });
      if (r.ok) {
        created += 1;
      } else {
        failed += 1;
        console.warn(`[setup-kibana] Security rule create failed (${rule.rule_id}, ${r.status}):`, (await r.text()).slice(0, 220));
      }
    }
  }
  console.log(`[setup-kibana] Elastic Security Detection Rules synced: ${created} created, ${updated} updated, ${unchanged} unchanged, ${failed} failed (total catalog: ${SECURITY_RULES.length})`);
}

async function main() {
  await ensureIndexTemplate();
  await waitForKibana();

  // 1. Configure Observability Default Log Source & Elastic Security defaultIndex
  await configureSecuritySolution();
  await upsertSavedObject('infrastructure-ui-source', 'default', {
    name: 'default',
    description: 'Purple Team SIEM Lab (Parsed Wazuh MITRE Alerts + Gateway HTTP Telemetry)',
    logIndices: { type: 'index_name', indexName: 'wazuh-alerts-*,gateway-http-*' },
    metricAlias: '.monitoring-*',
    logColumns: [
      { timestampColumn: { id: 'col-ts' } },
      { fieldColumn: { id: 'col-sev', field: 'purple.severity' } },
      { fieldColumn: { id: 'col-cat', field: 'purple.category' } },
      { fieldColumn: { id: 'col-mitre', field: 'purple.mitre_id' } },
      { fieldColumn: { id: 'col-tool', field: 'purple.tool' } },
      { fieldColumn: { id: 'col-summary', field: 'purple.summary' } },
      { fieldColumn: { id: 'col-payload', field: 'purple.payload' } },
      { fieldColumn: { id: 'col-http', field: 'purple.http_summary' } },
    ],
  });

  // 2. Create Data Views
  await upsertDataView('dv-wazuh-alerts', 'wazuh-alerts-*', 'Wazuh Manager Alerts');
  await upsertDataView('dv-gateway-http', 'gateway-http-*', 'Gateway HTTP Telemetry');
  await upsertDataView(
    'dv-security-alerts',
    '.internal.alerts-security.alerts-default-*',
    'Elastic Security Live Alerts',
  );
  await upsertDataView(
    'dv-observability-alerts',
    '.internal.alerts-observability.logs.alerts-default-*',
    'Observability Live Alerts',
  );

  // Set Wazuh Alerts as default data view
  await fetch(`${KIBANA}/api/data_views/default`, {
    method: 'POST',
    headers: HDR,
    body: JSON.stringify({ data_view_id: 'dv-wazuh-alerts', force: true }),
  });

  // 3. Provision Elastic Security Detection Engine Rules (Security -> Alerts) + Observability + Stack Health Rules
  await provisionSecurityDetectionRules();
  await provisionAlertRules();

  // 4. Create Saved Searches
  await upsertSavedObject(
    'search',
    'purple-lab-security-alerts',
    {
      title: 'Purple Lab — Live Elastic Security Alerts (NEXUS & ARTEX)',
      description: 'Live alerts generated by Elastic Security Detection Engine rules (Security -> Alerts)',
      columns: [
        'kibana.alert.severity',
        'kibana.alert.risk_score',
        'kibana.alert.rule.name',
        'purple.category',
        'purple.payload',
        'purple.summary',
        'source.ip',
        'purple.tool',
      ],
      sort: [['@timestamp', 'desc']],
      kibanaSavedObjectMeta: {
        searchSourceJSON: JSON.stringify({
          query: { query: '', language: 'kuery' },
          filter: [],
          indexRefName: 'kibanaSavedObjectMeta.searchSourceJSON.index',
        }),
      },
    },
    [{ id: 'dv-security-alerts', name: 'kibanaSavedObjectMeta.searchSourceJSON.index', type: 'index-pattern' }],
  );

  await upsertSavedObject(
    'search',
    'purple-lab-observability-alerts',
    {
      title: 'Purple Lab — Live Observability Alerts',
      description: 'Live alerts generated by Kibana Observability Log Threshold rules (active & recovered)',
      columns: [
        'kibana.alert.status',
        'kibana.alert.rule.name',
        'kibana.alert.reason',
        'kibana.alert.rule.tags',
        'kibana.alert.start',
      ],
      sort: [['@timestamp', 'desc']],
      kibanaSavedObjectMeta: {
        searchSourceJSON: JSON.stringify({
          query: { query: '', language: 'kuery' },
          filter: [],
          indexRefName: 'kibanaSavedObjectMeta.searchSourceJSON.index',
        }),
      },
    },
    [{ id: 'dv-observability-alerts', name: 'kibanaSavedObjectMeta.searchSourceJSON.index', type: 'index-pattern' }],
  );

  await upsertSavedObject(
    'search',
    'purple-lab-mitre-alerts',
    {
      title: 'Purple Lab — Wazuh MITRE Alerts (Parsed Feed)',
      description: 'Parsed, Nexus-style Wazuh Manager alerts with severity, category, MITRE ID, summary, and client tool',
      columns: ['purple.severity', 'purple.category', 'purple.mitre_id', 'purple.payload', 'purple.summary', 'purple.tool', 'source.ip'],
      sort: [['@timestamp', 'desc']],
      kibanaSavedObjectMeta: {
        searchSourceJSON: JSON.stringify({
          query: { query: 'rule.level >= 6', language: 'kuery' },
          filter: [],
          indexRefName: 'kibanaSavedObjectMeta.searchSourceJSON.index',
        }),
      },
    },
    [{ id: 'dv-wazuh-alerts', name: 'kibanaSavedObjectMeta.searchSourceJSON.index', type: 'index-pattern' }],
  );

  await upsertSavedObject(
    'search',
    'purple-lab-http-stream',
    {
      title: 'Purple Lab — Gateway HTTP Telemetry (Parsed Feed)',
      description: 'Clean parsed Nginx gateway stream grouped by endpoint class, HTTP status, latency, and client tool',
      columns: ['purple.status_class', 'purple.endpoint_group', 'purple.http_summary', 'purple.payload', 'purple.tool', 'source.ip'],
      sort: [['@timestamp', 'desc']],
      kibanaSavedObjectMeta: {
        searchSourceJSON: JSON.stringify({
          query: { query: '', language: 'kuery' },
          filter: [],
          indexRefName: 'kibanaSavedObjectMeta.searchSourceJSON.index',
        }),
      },
    },
    [{ id: 'dv-gateway-http', name: 'kibanaSavedObjectMeta.searchSourceJSON.index', type: 'index-pattern' }],
  );

  // 5. Create Unified Purple Team SIEM Overview Dashboard
  const panels = [
    {
      version: '8.15.3',
      type: 'search',
      gridData: { x: 0, y: 0, w: 48, h: 12, i: 'panel-sec-alerts' },
      panelIndex: 'panel-sec-alerts',
      embeddableConfig: { title: 'Live Elastic Security Detection Alerts (Security -> Alerts)', enhancements: {} },
      panelRefName: 'panel_0',
    },
    {
      version: '8.15.3',
      type: 'search',
      gridData: { x: 0, y: 12, w: 48, h: 14, i: 'panel-alerts' },
      panelIndex: 'panel-alerts',
      embeddableConfig: { title: 'Live Wazuh MITRE ATT&CK Alerts (Level >= 6)', enhancements: {} },
      panelRefName: 'panel_1',
    },
    {
      version: '8.15.3',
      type: 'search',
      gridData: { x: 0, y: 26, w: 48, h: 12, i: 'panel-http' },
      panelIndex: 'panel-http',
      embeddableConfig: { title: 'Gateway HTTP Request Telemetry (Nginx JSON)', enhancements: {} },
      panelRefName: 'panel_2',
    },
  ];

  await upsertSavedObject(
    'dashboard',
    'purple-team-siem-overview',
    {
      title: 'Purple Team SIEM Lab — Wazuh + Elastic Security Overview',
      description: 'End-to-end telemetry dashboard: OWASP Juice Shop -> Nginx -> Wazuh Agent -> Wazuh Manager -> Filebeat -> Elastic Security Detection Engine',
      panelsJSON: JSON.stringify(panels),
      optionsJSON: JSON.stringify({ useMargins: true, syncColors: false, hidePanelTitles: false }),
      timeRestore: true,
      timeTo: 'now',
      timeFrom: 'now-24h',
      kibanaSavedObjectMeta: {
        searchSourceJSON: JSON.stringify({ query: { query: '', language: 'kuery' }, filter: [] }),
      },
    },
    [
      { id: 'purple-lab-security-alerts', name: 'panel_0', type: 'search' },
      { id: 'purple-lab-mitre-alerts', name: 'panel_1', type: 'search' },
      { id: 'purple-lab-http-stream', name: 'panel_2', type: 'search' },
    ],
  );

  console.log('\n[setup-kibana] Done! Open Kibana views at:');
  console.log(`  Security Alerts:      ${KIBANA}/app/security/alerts`);
  console.log(`  Security Rules:       ${KIBANA}/app/security/rules/management`);
  console.log(`  SIEM Dashboard:       ${KIBANA}/app/dashboards#/view/purple-team-siem-overview`);
  console.log(`  Observability Alerts: ${KIBANA}/app/observability/alerts`);
  console.log(`  Stack Monitoring:     ${KIBANA}/app/monitoring`);
}

main().catch((err) => {
  console.error('[setup-kibana] ERROR:', err.message);
  process.exit(1);
});
