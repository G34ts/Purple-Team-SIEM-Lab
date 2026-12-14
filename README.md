# Purple Team SIEM & Detection Engineering Lab

A self-contained, loopback-isolated (`127.0.0.1`) **Purple Team & Detection Engineering** lab demonstrating the complete security telemetry closed loop:

> **OWASP Juice Shop -> Nginx JSON Access Gateway + Wazuh Agent -> Wazuh Manager (Custom MITRE ATT&CK Rules) -> Filebeat -> Elasticsearch 8.15 -> Kibana Elastic SIEM**

Designed to run smoothly on a **14–16 GB RAM developer workstation** (~2.7 GB total container footprint) alongside offensive testing tools for authorized local verification and defensive detection engineering.

---

## Architecture

```mermaid
flowchart LR
  Scanner["Authorized Local Test Runner"] -->|"HTTP 127.0.0.1:8085"| Gateway["siem-gateway\nNginx JSON Logs + Wazuh Agent 4.9"]
  Gateway --> Target["OWASP Juice Shop\n(Internal :3000)"]
  Gateway -->|"TCP 1514 / 1515\nAuto-Enrolled"| Wazuh["Wazuh Manager 4.9.2\nCustom XML Rules (100101–100111)"]
  Wazuh -->|"alerts.json"| Filebeat["Filebeat 8.15.3\n+ Stack Monitoring"]
  Gateway -.->|"access.json"| Filebeat
  Filebeat -->|"wazuh-alerts-*\ngateway-http-*\n.monitoring-beats-*"| ES["Elasticsearch 8.15.3\n(1 GB Heap, Loopback :9200)\n+ Self-Monitoring"]
  ES --> Kibana["Kibana 8.15.3 (:5601)\nSIEM Dashboard • Observability Alerts • Stack Monitoring"]
```

## Components & Local Endpoints

| Service | Local URL | Role |
|---|---|---|
| **Monitored Target Gateway** | `http://127.0.0.1:8085` | OWASP Juice Shop behind Nginx structured JSON logging + enrolled Wazuh Agent |
| **Kibana SIEM Overview** | `http://127.0.0.1:5601/app/dashboards#/view/purple-team-siem-overview` | Unified dashboard: Live Observability Alerts + Wazuh MITRE Alerts + Gateway HTTP Telemetry |
| **Kibana Observability Alerts** | `http://127.0.0.1:5601/app/observability/alerts` | Real-time firing alerts from 7 automated Log Threshold rules mapped to MITRE ATT&CK |
| **Elastic Stack Monitoring** | `http://127.0.0.1:5601/app/monitoring` | Live cluster health, JVM heap, CPU, disk, indexing/search latency across ES + Kibana + Filebeat |
| **Elasticsearch** | `http://127.0.0.1:9200` | Single-node SIEM store (`wazuh-alerts-*`, `gateway-http-*`, `.monitoring-*`) |
| **Wazuh Manager** | Internal (`1514`/`1515`) | Evaluates custom rules (`wazuh/local_rules.xml`) and emits `alerts.json` |
| **Filebeat** | Internal | 2-second NDJSON log shipper bridging Wazuh alerts & Nginx telemetry + Beat monitoring metrics |

---

## Live Observability Alerts & Stack Monitoring Health

Provisioned automatically via `scripts/setup-kibana.js` (idempotent, zero manual UI clicking):

- **7 Observability Log Threshold Alert Rules (`/app/observability/alerts`):**
  - `[Purple Lab] High-Severity Wazuh Alert Stream (Level >= 8)`
  - `[Purple Lab] SQL Injection Pattern Detected (T1190)`
  - `[Purple Lab] Path Traversal / Sensitive File Access (T1190, T1083)`
  - `[Purple Lab] Client-Side Script Injection / XSS Pattern (T1059.007)`
  - `[Purple Lab] Auth Brute-Force Burst (T1110)`
  - `[Purple Lab] BOLA / Unauthorized API Probing Burst (T1078, T1530)`
  - `[Purple Lab] Automated 404 Recon Scanner Burst (T1595.002)`
- **5 Elastic Stack Monitoring Health Rules (`/app/monitoring`):**
  - `[Stack Health] Elasticsearch Cluster Health Degradation`
  - `[Stack Health] Elasticsearch JVM Memory Usage Pressure` (`>85%` over `5m`)
  - `[Stack Health] Elastic Node CPU Usage Threshold` (`>85%` over `5m`)
  - `[Stack Health] Elastic Disk Usage Threshold` (`>80%` over `5m`)
  - `[Stack Health] Missing Stack Monitoring Data` (`15m` gap window)

---

## Custom MITRE ATT&CK Detection Coverage (`wazuh/local_rules.xml`)

| Rule ID | Severity (Level) | MITRE ATT&CK | Detection Behavior |
|---|---|---|---|
| `100102` | High (`10`) | `T1190` | SQL syntax pattern in request URI / query parameters |
| `100103` | High (`10`) | `T1190`, `T1083` | Path traversal or sensitive backup/key file access (`/ftp/*.bak`, `../`, `/encryptionkeys/`) |
| `100104` | High (`10`) | `T1190`, `T1059.007` | Client-side script injection patterns in request URI |
| `100105` / `100106` | Med (`5`) -> High (`10`) | `T1110` | Authentication brute-force burst (`>= 5` HTTP `401` on `/rest/user/login` within 60s) |
| `100107` / `100108` | Med (`6`) -> High (`10`) | `T1078`, `T1530` | Protected API / BOLA object probing burst (`>= 4` HTTP `401`/`403` on `/rest/basket`, `/api/Users`, `/rest/admin` within 60s) |
| `100109` / `100110` | Low (`3`) -> High (`8`) | `T1595.002` | Automated endpoint discovery / scanner burst (`>= 12` HTTP `404` within 30s) |
| `100111` | High (`9`) | `T1190` | Server-side HTTP `500` exception on `/rest/*` or `/api/*` |

See [`elastic/kql-queries.md`](./elastic/kql-queries.md) for matching Kibana KQL queries.

---

## Quick Start (Windows PowerShell + WSL2 Docker Engine)

```powershell
# 1. Start the full 6-container stack (with automatic WSL2 keepalive)
powershell -ExecutionPolicy Bypass -File .\lab.ps1 up

# 2. Provision Kibana Data Views, Observability Alerts, Stack Health Rules & Overview Dashboard
powershell -ExecutionPolicy Bypass -File .\lab.ps1 setup-kibana

# 3. Verify Wazuh Agent enrollment
powershell -ExecutionPolicy Bypass -File .\lab.ps1 agent

# 4. Run 15-point end-to-end telemetry, Observability Alert & Stack Monitoring verification
powershell -ExecutionPolicy Bypass -File .\lab.ps1 verify

# 5. Inspect live container RAM/CPU usage
powershell -ExecutionPolicy Bypass -File .\lab.ps1 stats

# 6. Shut down cleanly when finished
powershell -ExecutionPolicy Bypass -File .\lab.ps1 down
```

### Open the Live Views
- **Purple Team SIEM Overview Dashboard:** `http://127.0.0.1:5601/app/dashboards#/view/purple-team-siem-overview`
- **Live Observability Alerts:** `http://127.0.0.1:5601/app/observability/alerts`
- **Elastic Stack Monitoring (Health):** `http://127.0.0.1:5601/app/monitoring`
- **Target Web App (via Monitored Gateway):** `http://127.0.0.1:8085`
