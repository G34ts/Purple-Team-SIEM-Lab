# Elastic SIEM / Kibana KQL Detection Queries (MITRE ATT&CK Mapped)

Use these queries in **Kibana -> Discover** (`wazuh-alerts-*` or `gateway-http-*`) or **Elastic Security -> Rules**:

| # | Detection Scenario | MITRE ATT&CK | Wazuh Rule ID | Kibana KQL (`wazuh-alerts-*`) |
|---|---|---|---|---|
| 1 | SQL Syntax Injection Pattern | `T1190` | `100102` | `rule.id : "100102"` |
| 2 | Path Traversal / Sensitive File Access | `T1190`, `T1083` | `100103` | `rule.id : "100103"` |
| 3 | Client-Side Script Injection Pattern | `T1190`, `T1059.007` | `100104` | `rule.id : "100104"` |
| 4 | Authentication Brute-Force Burst (5+ 401s / 60s) | `T1110` | `100106` | `rule.id : "100106"` |
| 5 | Protected API / BOLA Probing Burst (4+ denials / 60s) | `T1078`, `T1530` | `100108` | `rule.id : "100108"` |
| 6 | Automated Endpoint Discovery Burst (12+ 404s / 30s) | `T1595.002` | `100110` | `rule.id : "100110"` |
| 7 | Server-Side HTTP 500 Fault on REST/API | `T1190` | `100111` | `rule.id : "100111"` |
| 8 | All High-Severity Purple Lab Alerts | All | `100102–100111` | `rule.groups : "purple_lab" and rule.level >= 8` |
