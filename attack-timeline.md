# Attack Timeline

Timestamps are normalized to UTC. Each stage links both the relevant raw-log excerpt and its representative Wazuh alert JSON.

| Timestamp (UTC) | Stage | Technique | Evidence | Alert ID |
|---|---|---|---|---|
| 2026-07-21 01:17:45 | SSH brute force | T1110.001 | `evidence/raw-logs/auth-log-bruteforce.log`<br>`evidence/wazuh-alerts-json/alert-100101.json` | 100101 |
| 2026-07-21 01:17:59 | Login after failures | T1110.001 | `evidence/raw-logs/auth-log-success.log`<br>`evidence/wazuh-alerts-json/alert-100110.json` | 100110 |
| 2026-07-21 01:18:32 | Privilege escalation | T1548.003 | `evidence/raw-logs/sudo-log-privesc.log`<br>`evidence/wazuh-alerts-json/alert-rule4-privesc.json` | 100120 |
| 2026-07-21 01:19:02 | Cron persistence simulation | T1053.003 | `evidence/raw-logs/cron-changes.log`<br>`evidence/wazuh-alerts-json/alert-rule5-persistence.json` | 100130 |

See `reports/incident-report.md` for the investigation narrative.
