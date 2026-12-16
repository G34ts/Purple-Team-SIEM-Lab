'use strict';

/**
 * Purple Team SIEM Lab — End-to-End Telemetry Pipeline Verifier
 * Verifies live flow:
 *   Target Gateway (:8085) -> Nginx JSON -> Wazuh Agent -> Wazuh Manager (local_rules.xml)
 *   -> alerts.json -> Filebeat -> Elasticsearch (:9200) -> Kibana (:5601)
 */

const GATEWAY = process.env.GATEWAY_URL || 'http://127.0.0.1:8085';
const ES = process.env.ES_URL || 'http://127.0.0.1:9200';
const KIBANA = process.env.KIBANA_URL || 'http://127.0.0.1:5601';
const ELASTIC_USER = process.env.ELASTIC_USER || 'elastic';
const ELASTIC_PASSWORD = process.env.ELASTIC_PASSWORD || 'purplelab123';
const AUTH = 'Basic ' + Buffer.from(`${ELASTIC_USER}:${ELASTIC_PASSWORD}`).toString('base64');

const _rawFetch = global.fetch;
global.fetch = (url, opts = {}) => {
  const u = String(url);
  if (u.startsWith(ES) || u.startsWith(KIBANA)) {
    const headers = Object.assign({ Authorization: AUTH }, opts.headers || {});
    return _rawFetch(url, { ...opts, headers });
  }
  return _rawFetch(url, opts);
};

let passed = 0;
let failed = 0;

function check(label, ok, detail = '') {
  if (ok) {
    passed += 1;
    console.log(`  PASS  ${label}${detail ? `  (${detail})` : ''}`);
  } else {
    failed += 1;
    console.error(`  FAIL  ${label}${detail ? `  (${detail})` : ''}`);
  }
}

async function queryRuleHits(ruleId) {
  try {
    const r = await fetch(`${ES}/wazuh-alerts-*/_count`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: { term: { 'rule.id': String(ruleId) } } }),
    });
    if (!r.ok) return 0;
    const d = await r.json();
    return Number(d.count) || 0;
  } catch (_) {
    return 0;
  }
}

async function main() {
  console.log('=== 1. Checking core lab endpoints ===');
  const gwHealth = await fetch(`${GATEWAY}/gateway-health`);
  check('SIEM Gateway health (:8085)', gwHealth.ok, `HTTP ${gwHealth.status}`);

  const jsVer = await fetch(`${GATEWAY}/rest/admin/application-version`);
  const jsJson = jsVer.ok ? await jsVer.json() : null;
  check('OWASP Juice Shop reachable via Gateway', Boolean(jsVer.ok && jsJson && jsJson.version), jsJson ? `v${jsJson.version}` : '');

  const esHealth = await fetch(`${ES}/_cluster/health`);
  const esJson = esHealth.ok ? await esHealth.json() : null;
  check('Elasticsearch cluster healthy (:9200)', Boolean(esJson && ['green', 'yellow'].includes(esJson.status)), esJson ? esJson.status : '');

  const kbnStatus = await fetch(`${KIBANA}/api/status`);
  const kbnJson = kbnStatus.ok ? await kbnStatus.json() : null;
  const kbnLevel = kbnJson && kbnJson.status && kbnJson.status.overall && kbnJson.status.overall.level;
  check('Kibana SIEM ready (:5601)', kbnLevel === 'available' || kbnLevel === 'degraded', kbnLevel || '');

  console.log('\n=== 2. Emitting controlled telemetry test traffic to local :8085 ===');
  const tag = `siemcheck_${Date.now()}`;
  const UA = { 'User-Agent': 'PurpleLab-Telemetry-Verifier/1.0' };

  // Test Rule 100102 (SQL syntax pattern detection)
  await fetch(`${GATEWAY}/rest/products/search?q=${encodeURIComponent(`apple' or 1=1-- ${tag}`)}`, { headers: UA }).catch(() => {});

  // Test Rule 100103 (Sensitive file / traversal pattern detection)
  await fetch(`${GATEWAY}/ftp/package.json.bak?t=${tag}`, { headers: UA }).catch(() => {});

  // Test Rule 100104 (Script injection pattern detection)
  await fetch(`${GATEWAY}/rest/products/search?q=${encodeURIComponent(`<script>void(0)</script>${tag}`)}`, { headers: UA }).catch(() => {});

  // Test Rule 100105 + 100106 (Auth failure burst: 6x invalid login -> 401)
  for (let i = 0; i < 6; i += 1) {
    await fetch(`${GATEWAY}/rest/user/login`, {
      method: 'POST',
      headers: { ...UA, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: `siem-test-${i}@local.test`, password: 'invalid-test-password' }),
    }).catch(() => {});
  }

  // Test Rule 100107 + 100108 (Unauthorized protected API probing burst: 5x /rest/basket/1 -> 401)
  for (let i = 1; i <= 5; i += 1) {
    await fetch(`${GATEWAY}/rest/basket/${i}?t=${tag}`, { headers: UA }).catch(() => {});
  }

  // Test Rule 100109 + 100110 (404 endpoint/resource discovery burst: 14x non-existent product IDs -> HTTP 404)
  for (let i = 1; i <= 14; i += 1) {
    await fetch(`${GATEWAY}/api/Products/${999900 + i}?t=${tag}`, { headers: UA }).catch(() => {});
  }

  const ruleMatrix = [
    ['100102', 'SQL syntax pattern alert (T1190)'],
    ['100103', 'Sensitive file / traversal alert (T1190, T1083)'],
    ['100104', 'Script injection pattern alert (T1059.007)'],
    ['100106', 'Auth brute-force burst alert (T1110)'],
    ['100108', 'Protected API / BOLA probing burst alert (T1078, T1530)'],
    ['100110', 'Automated 404 scanner burst alert (T1595.002)'],
  ];

  console.log('Waiting up to 20s for Wazuh Agent -> Wazuh Manager -> Filebeat -> Elasticsearch ingestion...');
  const deadline = Date.now() + 20_000;
  let ruleHits = {};
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 2000));
    await fetch(`${ES}/_refresh`, { method: 'POST' }).catch(() => {});
    const counts = await Promise.all(ruleMatrix.map(([id]) => queryRuleHits(id)));
    ruleHits = Object.fromEntries(ruleMatrix.map(([id], idx) => [id, counts[idx]]));
    if (counts.every((c) => c > 0)) break;
  }

  console.log('\n=== 3. Verifying indexed telemetry & MITRE alerts in Elasticsearch ===');
  const httpCountRes = await fetch(`${ES}/gateway-http-*/_count`);
  const httpCountJson = httpCountRes.ok ? await httpCountRes.json() : { count: 0 };
  check('Raw Nginx HTTP telemetry indexed in gateway-http-*', (httpCountJson.count || 0) >= 20, `docs=${httpCountJson.count || 0}`);

  const alertCountRes = await fetch(`${ES}/wazuh-alerts-*/_count`);
  const alertCountJson = alertCountRes.ok ? await alertCountRes.json() : { count: 0 };
  check('Wazuh Manager alerts indexed in wazuh-alerts-*', (alertCountJson.count || 0) >= 1, `docs=${alertCountJson.count || 0}`);

  for (const [id, desc] of ruleMatrix) {
    const hits = ruleHits[id] || 0;
    check(`Wazuh Rule ${id}: ${desc}`, hits > 0, `hits=${hits}`);
  }

  console.log('\n=== 4. Verifying Stack Monitoring & Live Observability Alerts ===');
  const monEsRes = await fetch(`${ES}/.monitoring-es-7-*/_count`);
  const monEsCount = monEsRes.ok ? (await monEsRes.json()).count || 0 : 0;
  const monKbnRes = await fetch(`${ES}/.monitoring-kibana-7-*/_count`);
  const monKbnCount = monKbnRes.ok ? (await monKbnRes.json()).count || 0 : 0;
  const monBeatsRes = await fetch(`${ES}/.monitoring-beats-7-*/_count`);
  const monBeatsCount = monBeatsRes.ok ? (await monBeatsRes.json()).count || 0 : 0;
  check(
    'Stack Monitoring telemetry active (ES + Kibana + Filebeat)',
    monEsCount > 0 && monKbnCount > 0 && monBeatsCount > 0,
    `es=${monEsCount}, kibana=${monKbnCount}, beats=${monBeatsCount}`,
  );

  const rulesRes = await fetch(`${KIBANA}/api/alerting/rules/_find?per_page=100`, { headers: { 'kbn-xsrf': 'true' } });
  const rulesJson = rulesRes.ok ? await rulesRes.json() : { data: [] };
  const obsRulesCount = (rulesJson.data || []).filter((r) => r.consumer === 'logs' && r.enabled).length;
  const monRulesCount = (rulesJson.data || []).filter((r) => r.consumer === 'monitoring' && r.enabled).length;
  check(
    'Observability & Stack Health alert rules provisioned',
    obsRulesCount >= 7 && monRulesCount >= 5,
    `observability=${obsRulesCount}, stack_health=${monRulesCount}`,
  );

  // Wait up to 65s for Kibana Task Manager (1m schedule) to fire live Observability alerts
  let obsAlertsCount = 0;
  const obsDeadline = Date.now() + 65_000;
  while (Date.now() < obsDeadline) {
    await fetch(`${ES}/.internal.alerts-observability.logs.alerts-default-*/_refresh`, { method: 'POST' }).catch(() => {});
    const obsRes = await fetch(`${ES}/.internal.alerts-observability.logs.alerts-default-*/_count`);
    obsAlertsCount = obsRes.ok ? (await obsRes.json()).count || 0 : 0;
    if (obsAlertsCount > 0) break;
    await new Promise((r) => setTimeout(r, 4000));
  }
  check(
    'Live Observability Alerts fired in Kibana (/app/observability/alerts)',
    obsAlertsCount > 0,
    `alerts=${obsAlertsCount}`,
  );

  console.log(`\n=== Result: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error('Verifier error:', err.message);
  process.exit(1);
});
