# SSH Attack Incident Report

| Report metadata | Value |
|---|---|
| Report date | 2026-07-22 |
| Analyst | Alekya Veluri |
| Classification | Internal Lab Exercise |
| Incident window | 2026-07-21 01:17:36–01:19:02 UTC |

## Executive summary

This authorized exercise reproduced an SSH compromise chain entirely within an isolated VirtualBox lab. A Kali Linux system generated repeated authentication failures against an Ubuntu target, followed by successful access to the lab account, sudo-based shell elevation, and a controlled crontab modification. Wazuh generated confirmed alerts for all four principal stages. No production systems or real data were involved, and Linux discovery remains a documented telemetry gap.

## Scope and environment

| System | Role | Address |
|---|---|---|
| Kali GNU/Linux Rolling | Attacker | 192.168.220.10 |
| Ubuntu 26.04 LTS | Target and Wazuh 4.14.6 agent | 192.168.220.20 |
| Wazuh 4.14.6 on Ubuntu 26.04 LTS | Manager, indexer, and dashboard | 192.168.220.30 |

The systems operated on an isolated VirtualBox host-only network (`192.168.220.0/24`). The documented attack chain ran from 2026-07-21 01:17:36 through 01:19:02 UTC.

## Attack timeline

The chronological, evidence-indexed sequence is maintained in [`../attack-timeline.md`](../attack-timeline.md). Each stage links both its source-log excerpt and representative Wazuh alert JSON.

## Detailed narrative

At 01:17:36 UTC, the Ubuntu target began recording failed SSH authentication events for `labuser` from `192.168.220.10`. The attempts continued through 01:17:45 and exceeded the configured threshold of five failures from the same source within 60 seconds. Wazuh rule `100101` generated the SSH brute-force alert at 01:17:45.

Fourteen seconds later, at 01:17:59, the target accepted a password for `labuser` from the same source IP over source port `52396` and opened an SSH session. Because the successful authentication followed the brute-force alert from the same source, Wazuh rule `100110` generated the correlated successful-login alert. This transition from repeated failure to successful access is mapped to Password Guessing (`T1110.001`).

At 01:18:32, approximately 33 seconds after access, `labuser` used sudo to execute `/usr/bin/bash` as `root` from `/home/labuser`. Wazuh rule `100120` identified the sudo-launched shell as Abuse Elevation Control Mechanism: Sudo (`T1548.003`). The rule is intentionally limited to direct shell-elevation commands and does not claim broad privilege-escalation coverage.

At 01:19:02, the user crontab emitted a `REPLACE` event followed by `END EDIT`. Wazuh rule `100130` generated the cron-modification alert mapped to Scheduled Task/Job: Cron (`T1053.003`). The exercise used a harmless comment to produce the change event; no functional persistence payload was installed.

Post-login discovery commands were also exercised, but the available process-execution telemetry was not reliably received and parsed. No confirmed discovery alert is claimed.

## Impact assessment

The exercise affected only disposable systems on an isolated lab network. Within that scope, the simulated attacker authenticated to the target account and opened a root shell, representing full host compromise if the same activity occurred in production. The cron stage demonstrated detection of a persistence-related configuration change without installing an executable payload.

## Evidence

The investigation is supported by:

- Source-log excerpts in [`../evidence/raw-logs/`](../evidence/raw-logs/)
- Representative Wazuh alert JSON in [`../evidence/wazuh-alerts-json/`](../evidence/wazuh-alerts-json/)
- Terminal and dashboard captures in [`../evidence/screenshots/`](../evidence/screenshots/)
- The complete Wazuh attack-chain view in [`09-wazuh-dashboard-full-timeline.png`](../evidence/screenshots/09-wazuh-dashboard-full-timeline.png)

## MITRE ATT&CK mapping

| Tactic | Technique | Rule ID |
|---|---|---:|
| Credential Access | Brute Force: Password Guessing (T1110.001) | 100101 |
| Credential Access | Brute Force: Password Guessing (T1110.001) | 100110 |
| Privilege Escalation | Abuse Elevation Control Mechanism: Sudo (T1548.003) | 100120 |
| Persistence | Scheduled Task/Job: Cron (T1053.003) | 100130 |

## Detection gaps and limitations

- Discovery commands such as `whoami`, `id`, and `uname` were not reliably captured as process-execution events.
- SSH attempts below five failures per minute may evade rule `100101`.
- Distributed guessing across multiple source IPs is not covered by the same-source correlation.
- Rule `100120` detects selected sudo-launched shells; it does not cover sudoers modification, SUID abuse, kernel exploits, or other elevation paths.
- Rule `100130` is limited to cron modification. SSH-key and systemd persistence remain future coverage.
- The Sigma files document draft, portable intent and have not been validated through `sigma-cli` or backend conversion. The Wazuh rules and captured alerts are the tested implementation.

See [`../detections/detection-logic.md`](../detections/detection-logic.md) for the complete rule rationale, false-positive considerations, and tuning notes.

## Remediation recommendations

| Priority | Recommendation | Rationale |
|---|---|---|
| Immediate | Disable SSH password authentication where operationally possible and require managed keys. | Reduces exposure to password guessing. |
| Immediate | Rate-limit SSH attempts and deploy an automated blocking control such as fail2ban. | Interrupts repeated authentication attempts before the detection threshold is exceeded. |
| Short term | Restrict sudo entitlements and alert on interactive root shells and privilege-policy changes. | Reduces and monitors direct elevation paths. |

## Appendix

- [Attack timeline](../attack-timeline.md)
- [Detection logic and tuning notes](../detections/detection-logic.md)
- [Validated Wazuh rules](../detections/wazuh/local_rules.xml)
- [Draft Sigma rules](../detections/sigma/)
- [Raw-log evidence](../evidence/raw-logs/)
- [Wazuh alert JSON](../evidence/wazuh-alerts-json/)
- [Screenshot evidence](../evidence/screenshots/)
