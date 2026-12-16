# Purple Team SIEM & Detection Engineering Lab

A self-contained, loopback-isolated (`127.0.0.1`) **Dual-Target Purple Team & Detection Engineering** lab demonstrating the complete offensive-to-defensive telemetry closed loop across **100 NEXUS-BOUNTY attack templates** and **ARTEX autonomous pentesting workflows**:

> **OWASP Juice Shop (`:8085`) + NEXUS CyberRange 94-Route Target (`:8086`) -> Dual-Port Nginx JSON Gateway + Wazuh Agent -> Wazuh Manager (43 MITRE ATT&CK Rules) -> Filebeat -> Elasticsearch 8.15 (`xpack.security`) -> Kibana Elastic Security (`32 Live Detection Engine Rules`)**

Designed to run smoothly on a **14–16 GB RAM developer workstation** (~3.0 GB total container footprint) alongside NEXUS-BOUNTY and ARTEX for authorized local purple-team verification and defensive detection engineering.

---

## Architecture

```mermaid
flowchart LR
  Scanner["NEXUS-BOUNTY (:3000)\n+ ARTEX 0.7.0 (:8787)"] -->|"HTTP :8085 (Realistic SPA)"| Gateway["siem-gateway\nDual-Port Nginx JSON Telemetry\n+ Wazuh Agent 4.9"]
  Scanner -->|"HTTP :8086 (94-Route Range)"| Gateway
  Gateway --> Juice["OWASP Juice Shop\n(Internal :3000)"]
  Gateway --> Range["NEXUS CyberRange + Portal\n(Internal :8112 -> :8111)\nVulnerable + Hardened Controls"]
  Gateway -->|"TCP 1514 / 1515"| Wazuh["Wazuh Manager 4.9.2\n43 Custom XML Rules (100101-100143)"]
  Wazuh -->|"alerts.json"| Filebeat["Filebeat 8.15.3\n+ Stack Monitoring"]
  Gateway -.->|"access.json"| Filebeat
  Filebeat -->|"wazuh-alerts-*\ngateway-http-*\n(ECS Normalized)"| ES["Elasticsearch 8.15.3\n(xpack.security enabled, :9200)"]
  ES --> Kibana["Kibana 8.15.3 (:5601)\nSecurity > Alerts (32 Active Rules)\nSIEM Overview • Stack Monitoring"]
```

---

## Components & Local Endpoints

| Service | Local URL | Role |
|---|---|---|
| **Target 1: OWASP Juice Shop** | `http://127.0.0.1:8085` | Realistic full-stack SPA behind Nginx JSON telemetry + Wazuh Agent (`target_app: owasp-juice-shop`) |
| **Target 2: NEXUS CyberRange Portal** | `http://127.0.0.1:8086/portal` | Interactive 94-route AppSec & Detection Range covering GraphQL, OAuth 2.0, JWT (`alg:none`/`kid`/RS→HS), Next.js bypass, Cache Poisoning/Deception, Race Conditions, HPP, XXE, SSRF/IMDS, API v1/v2 drift + hardened negative controls (`target_app: nexus-cyberrange`) |
| **Kibana Security > Alerts** | `http://127.0.0.1:5601/app/security/alerts` | Live Elastic Security alerts from **32 active MITRE ATT&CK Detection Rules** (login: `elastic` / `purplelab123`) |
| **Kibana Security > Rules** | `http://127.0.0.1:5601/app/security/rules/management` | Full rule catalog mapping all 100 NEXUS templates & ARTEX skills |
| **Kibana SIEM Overview** | `http://127.0.0.1:5601/app/dashboards#/view/purple-team-siem-overview` | Unified dashboard: Live Elastic Security Alerts + Wazuh MITRE Alerts + Gateway HTTP Telemetry |
| **Elastic Stack Monitoring** | `http://127.0.0.1:5601/app/monitoring` | Live cluster health, JVM heap, CPU, disk, indexing/search latency across ES + Kibana + Filebeat |
| **Elasticsearch** | `http://127.0.0.1:9200` | Single-node SIEM store (`wazuh-alerts-*`, `gateway-http-*`, `.internal.alerts-security.alerts-default-*`) |

---

## Detection Engineering Coverage

- **Enriched Gateway Telemetry (`gateway/nginx.conf`):** Logs URI, status, latency, `target_app`, forwarding/bypass headers (`req_host`, `x_forwarded_host`, `x_original_url`, `x_rewrite_url`, `x_custom_ip_auth`, `x_middleware_subrequest`, `x_method_override`, `origin`, `transfer_encoding`), safe JWT JOSE header classification (`jwt_probe` — never logs secrets), and multi-line-safe `req_body` snippet (capped at 1,024 bytes).
- **43 Custom Wazuh MITRE ATT&CK Rules (`wazuh/local_rules.xml`, IDs `100101`–`100143`):** Ordered from high-specificity payload/header signatures to generic burst & recon trackers so specific attacks are never shadowed by 404/500/scanner catch-alls.
- **32 Active Elastic Security Detection Engine Rules (`scripts/security-rules-catalog.js`):** Provisioned automatically via `scripts/setup-kibana.js` with full ECS normalization (`event.severity` as `long`, `http.request.method`, `http.response.status_code`, `url.path`, `source.ip`, `user_agent.original`), MITRE ATT&CK tactics/techniques, risk scores, and template tags:
  - **Injection & RCE:** SQLi (URI & Body), LFI / Path Traversal / Null-Byte / `php2shell`, XSS / Stored XSS / Email HTML, SSTI / OS CMDi / Prototype Pollution, NoSQLi (URI & Body), XXE, JNDI / Deserialization, CRLF, HTTP Request Smuggling, Generic Request Body Injection
  - **Access Control & API:** BOLA / IDOR, 403 & WAF Bypass Ladder, Next.js Middleware Bypass (`CVE-2025-29927`), JWT Tampering (`alg:none`, `kid`, alg confusion), GraphQL Introspection / BOLA / Suggestions, HTTP Method Tampering / BFLA, API Version Drift, OAuth Redirect / State Abuse, Auth Brute-Force / Default Creds
  - **Browser, Cache & Logic:** SSRF / IMDS / Open Redirect, Host Header / Reset / Unkeyed Cache Poisoning, Web Cache Deception, CORS Origin Spoofing, Mass Assignment & Business Logic Manipulation, High-Concurrency Race Condition Burst, HPP / Duplicate JSON Key, File Upload / SVG XSS / Parser Submission
  - **Recon & Catch-All:** Exposed Secrets / `.env` / `.git` / Source Maps / Debug Routes, 404 Recon Scanner Burst, HTTP 500 REST Fault, Automated Scanner / NEXUS / ARTEX / Passive Audit Fingerprint, and High/Critical Wazuh Catch-All (`rule.level >= 9`).
- **5 Elastic Stack Health Rules (`/app/monitoring`):** Cluster health degradation, JVM heap pressure (`>85%`), Node CPU (`>85%`), Disk usage (`>80%`), and Missing Stack Monitoring data.

---

## Quick Start (Windows PowerShell + WSL2 Docker Engine)

```powershell
# 1. Start the full 7-container stack (with automatic WSL2 keepalive)
powershell -ExecutionPolicy Bypass -File .\lab.ps1 up

# 2. Provision ECS Pipelines, Data Views, 32 Security Detection Rules, Stack Health Rules & Overview Dashboard
powershell -ExecutionPolicy Bypass -File .\lab.ps1 setup-kibana

# 3. Verify Wazuh Agent enrollment
powershell -ExecutionPolicy Bypass -File .\lab.ps1 agent

# 4. Run end-to-end telemetry & alert verification
powershell -ExecutionPolicy Bypass -File .\lab.ps1 verify

# 5. Inspect live container RAM/CPU usage
powershell -ExecutionPolicy Bypass -File .\lab.ps1 stats

# 6. Shut down cleanly when finished
powershell -ExecutionPolicy Bypass -File .\lab.ps1 down
```
