# SSH Attack Detection Lab

This project demonstrates an end-to-end Linux attack and detection workflow in an isolated VirtualBox lab. A Kali Linux attacker targets an Ubuntu Server over SSH, while a Wazuh agent forwards authentication, sudo, and persistence telemetry to a Wazuh manager. Custom Wazuh and Sigma detections identify SSH brute force, a successful login after failures, privilege escalation, and cron persistence. The resulting evidence is reconstructed as an incident timeline and report.

## Scope

Version 1 covers a Linux-only attack and detection workflow:

- SSH brute force followed by successful access
- Post-login discovery testing, retained as a documented telemetry gap
- Controlled sudo privilege escalation and cron modification
- Sigma rules mapped to MITRE ATT&CK, validated through Wazuh alerts and incident reporting

## Architecture

```text
Kali attacker                 Ubuntu target                 Wazuh manager
192.168.220.10  ---------->  192.168.220.20  ---------->  192.168.220.30
Attack activity               Wazuh agent/auditd            Manager/indexer/dashboard
          Isolated VirtualBox host-only network: 192.168.220.0/24
```

## Tools and telemetry

| Component | Version or configuration |
|---|---|
| Kali attacker | Kali GNU/Linux Rolling |
| Kali OpenSSH client | OpenSSH 10.3p1 (Debian-4), OpenSSL 3.6.2 |
| Ubuntu target | Ubuntu 26.04 LTS |
| Ubuntu OpenSSH | OpenSSH 10.2p1 (Ubuntu-2ubuntu3.4), OpenSSL 3.5.5 |
| Wazuh agent | 4.14.6, revision rc2 |
| Wazuh stack | 4.14.6, single-node Docker deployment |
| Wazuh manager OS | Ubuntu 26.04 LTS |
| Docker Engine | 29.1.3 |
| Docker Compose | 2.40.3+ds1-0ubuntu1 |
| Telemetry | `/var/log/auth.log`, auditd, Wazuh file-integrity monitoring, and alert JSON |

The failed authentications were generated manually with the OpenSSH `ssh` client.

## Detection coverage

| Rule ID | Detection | MITRE ATT&CK | Status |
|---:|---|---|---|
| 100101 | SSH brute force | T1110, T1110.001 | Confirmed |
| 100110 | Successful SSH login after failures | T1110.001 | Confirmed |
| 100120 | Suspicious sudo command | T1548, T1548.003 | Confirmed |
| 100130 | Cron persistence modification | T1053, T1053.003 | Confirmed |
| — | Linux discovery commands | T1082, T1087, T1033 | Known telemetry gap |

> **Validation status:** The Sigma v2 files are drafts that document portable detection intent; they have not been validated through `sigma-cli` or backend conversion. Only the Wazuh rules in `detections/wazuh/local_rules.xml` have been tested and confirmed with the evidence in this repository.

The deployable rules are in [detections/wazuh/local_rules.xml](detections/wazuh/local_rules.xml). Design rationale and tuning notes are in [detections/detection-logic.md](detections/detection-logic.md).

## Attack chain

1. Generate at least five failed SSH authentications from Kali within 60 seconds.
2. Authenticate successfully from the same source IP using the lab account.
3. Run identity and host discovery commands in the SSH session.
4. Execute the controlled sudo privilege-escalation test.
5. Create a harmless test file in `/etc/cron.d/` to generate persistence telemetry.
6. Export the relevant raw events and representative Wazuh alert JSON.
7. Remove the test persistence artifact and document cleanup.

See [attack-timeline.md](attack-timeline.md) for the evidence index and [reports/incident-report.md](reports/incident-report.md) for the investigation deliverable.

## Featured evidence

![Full Wazuh attack-chain timeline](evidence/screenshots/09-wazuh-dashboard-full-timeline.png)

The dashboard timeline shows the correlated SSH brute-force alert (`100101`), successful login after failures (`100110`), suspicious sudo activity (`100120`), and cron modification (`100130`).

| SSH brute-force detection | Successful login after failures |
|---|---|
| ![Wazuh rule 100101](evidence/screenshots/02-wazuh-alert-100101.png) | ![Wazuh rule 100110](evidence/screenshots/04-wazuh-alert-100110.png) |

## Known gap

Discovery commands such as `whoami`, `id`, and `uname` were executed but were not reliably received and parsed as auditd process-execution events in Wazuh. The project therefore treats discovery as a documented telemetry gap.

## Reproduction summary

Use three VMs on an isolated host-only network: Kali at `192.168.220.10`, an Ubuntu target at `192.168.220.20`, and a Wazuh manager at `192.168.220.30`. Enroll the target agent, confirm `/var/log/auth.log` and auditd collection, deploy `local_rules.xml`, restart the Wazuh manager, then execute the attack chain above. Use only disposable lab credentials and take clean VM snapshots first.

## Future improvements

- Repair and validate auditd process-execution telemetry for discovery detection.
- Add automated rule testing for Sigma and Wazuh rule logic, including Sigma backend conversion checks.
- Expand persistence coverage to SSH authorized keys and systemd services.
- Add rate-aware detection for slow or distributed password guessing.

## Safety

This repository is for an isolated, authorized lab. No production systems, real credentials, or personal data are used.

Before publishing evidence, redact external IP addresses, hostnames, usernames, credentials, tokens, and other identifying data. Do not run the attack procedures against systems you do not own or have explicit permission to test.