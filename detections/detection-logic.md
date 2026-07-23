# Detection Logic

## Overview

This document defines the detection logic for the Detection Engineering and Incident Response Lab. The repository uses Sigma v2 rules for portable detection-as-code and Wazuh XML for the implementation validated in the lab.

Canonical Sigma location:

```text
detections/sigma/
```

Validated Wazuh deployment location:

```text
detections/wazuh/
```

## Implementation Model

Only the Wazuh XML rules have been tested and confirmed with captured alerts in this lab.

The initial detection set focuses on a Linux SSH compromise chain:

1. SSH brute-force activity.
2. Successful login after repeated failures.
3. Post-login discovery commands.
4. Privilege escalation behavior.
5. Cron persistence modification.

## Rule Summary

| Rule | Sigma File | Main Log Source | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| SSH brute-force | `detections/sigma/ssh-bruteforce.yml` | `/var/log/auth.log` | Medium | T1110, T1110.001 |
| Successful login after failures | `detections/sigma/ssh-success-after-failure.yml` | `/var/log/auth.log` | High | T1110.001 |
| Discovery commands | Not implemented | auditd process execution | Low/Medium | T1082, T1087, T1033 |
| Sudo shell execution | `detections/sigma/privilege-escalation.yml` | `/var/log/auth.log`, journald | High | T1548, T1548.003 |
| Cron persistence modification | `detections/sigma/cron-persistence.yml` | journald, auditd, Wazuh FIM | High | T1053, T1053.003 |

## Rule 1: SSH Brute Force

### Purpose

Detect repeated failed SSH login attempts from the same source IP address.

### Log Source

```text
/var/log/auth.log
```

Expected log patterns:

```text
Failed password
Invalid user
authentication failure
```

### Detection Logic

The Sigma file defines a base SSH-failure event and an `event_count` correlation that alerts when one source IP generates five or more failures within 60 seconds. Wazuh rule 100101 implements the tested threshold natively.

### Threshold Reasoning

One or two failed password attempts can happen during normal user activity. Five failures in one minute from the same source is more suspicious and is a reasonable starting point for this controlled lab.

### MITRE ATT&CK Mapping

| Technique | Name |
|---|---|
| T1110 | Brute Force |
| T1110.001 | Password Guessing |

### Expected False Positives

- A legitimate user repeatedly mistyping a password.
- An administrator testing SSH access.
- A script or service using stale credentials.

### Expected False Negatives

- Slow brute-force attempts below the threshold.
- Attempts distributed across multiple source IPs.
- Failed authentication patterns not parsed consistently by the log source.

### Test Method

From `kali-attacker`, attempt multiple failed SSH logins against `ubuntu-target`:

```bash
ssh labuser@192.168.220.20
```

Enter the wrong password at least five times within one minute.

### Test Status

- Status: Confirmed
- Evidence screenshot: `evidence/screenshots/02-wazuh-alert-100101.png`
- Log excerpt: `evidence/raw-logs/auth-log-bruteforce.log`

## Rule 2: Successful Login After Failures

### Purpose

Detect a successful SSH login that occurs shortly after repeated failed login attempts from the same source IP.

### Log Source

```text
/var/log/auth.log
```

Expected log patterns:

```text
Failed password
Accepted password
Accepted publickey
```

### Detection Logic

The Sigma file defines failure and success base events, an `event_count` failure threshold, and a `temporal_ordered` correlation grouped by source IP. Wazuh rule 100110 provides the tested native correlation.

### Threshold Reasoning

A successful login after repeated failures is more severe than brute-force activity alone because it may indicate that the attacker guessed or obtained a valid credential.

### MITRE ATT&CK Mapping

| Technique | Name |
|---|---|
| T1110.001 | Password Guessing |

### Expected False Positives

- A legitimate user forgetting and then remembering a password.
- A helpdesk-assisted login after password reset.
- An administrator testing a lab account.

### Expected False Negatives

- Successful login from a different source IP than the failed attempts.
- A long delay between failed attempts and successful login.
- Successful public key login after password failures if the rule only checks password auth.

### Test Method

From `kali-attacker`, generate several failed SSH login attempts, then log in successfully as `labuser`:

```bash
ssh labuser@192.168.220.20
```

### Test Status

- Status: Confirmed
- Evidence screenshot: `evidence/screenshots/04-wazuh-alert-100110.png`
- Log excerpt: `evidence/raw-logs/auth-log-success.log`

## Rule 3: Discovery Commands

### Purpose

Detect common Linux discovery commands executed after initial access.

### Log Source

```text
auditd process execution events
/var/log/audit/audit.log
```

### Detection Logic

Alert when a non-admin lab user executes common discovery commands such as:

```text
whoami
id
uname
hostname
sudo -l
cat /etc/passwd
cat /etc/shadow
find / -perm -4000
```

### Detection Notes

Discovery commands are often benign by themselves. This rule becomes more valuable when correlated with suspicious SSH activity, a newly opened SSH session, or other attacker behavior.

### MITRE ATT&CK Mapping

| Technique | Name |
|---|---|
| T1082 | System Information Discovery |
| T1087 | Account Discovery |
| T1033 | System Owner/User Discovery |

### Expected False Positives

- Normal Linux troubleshooting.
- Administrator inventory checks.
- Users checking identity or permissions.

### Expected False Negatives

- Discovery performed with alternative commands not included in the rule.
- Commands executed through scripts where command-line details are incomplete.
- Commands not captured if auditd process execution is not configured correctly.

### Test Method

On `ubuntu-target`, run:

```bash
whoami
id
uname -a
hostname
sudo -l
cat /etc/passwd
find / -perm -4000 2>/dev/null
```

### Test Status

- Status: Known gap for version 1
- Evidence screenshot: N/A
- Log excerpt: N/A
- Notes: Discovery commands such as `whoami`, `id`, and `uname` were tested, but they were not reliably visible in Wazuh during detection testing.

## Rule 4: Sudo Shell Execution

### Purpose

Detect sudo commands that launch an interactive root shell on the Linux target.

### Log Sources

```text
/var/log/auth.log
journald sudo events
```

### Detection Logic

Alert when sudo executes one of the shell-elevation commands validated by the Sigma and Wazuh rules:

```text
sudo /bin/bash
sudo /usr/bin/bash
sudo /bin/sh
sudo /usr/bin/sh
sudo /bin/su
sudo /usr/bin/su
```

### Detection Notes

This rule is intentionally narrow. It identifies direct shell elevation through sudo and does not claim broad privilege-escalation coverage. In this lab, a shell launched by `labuser` is high-value because that account is the intentionally weak account used in the attack chain.

### MITRE ATT&CK Mapping

| Technique | Name |
|---|---|
| T1548 | Abuse Elevation Control Mechanism |
| T1548.003 | Sudo and Sudo Caching |

### Expected False Positives

- Authorized administrators opening a root shell for maintenance.
- Approved troubleshooting performed through sudo.

### Expected False Negatives

- `sudo -l` enumeration and other sudo commands that do not launch a shell.
- Modification of `/etc/sudoers` or `/etc/sudoers.d/`.
- SUID binary abuse.
- Privilege escalation that does not use sudo.
- Kernel or application exploit activity with weak log visibility.

### Test Method

On `ubuntu-target`, launch a controlled root shell and exit it immediately after validation:

```bash
sudo /bin/bash
whoami
exit
```

### Test Status

- Status: Confirmed in Wazuh
- Evidence screenshot: `evidence/screenshots/06-wazuh-alert-rule4.png`
- Log excerpt: `evidence/raw-logs/sudo-log-privesc.log`


## Rule 5: Cron Persistence Modification
### Purpose

Detect creation or modification of Linux cron schedules that could establish persistence.

### Log Sources

```text
journald crontab events
auditd
Wazuh file integrity monitoring
```

### Detection Logic

Alert on a `crontab` replacement event or a file change in common cron scheduling paths:

```text
/etc/crontab
/etc/cron.d/
/etc/cron.daily/
/etc/cron.hourly/
/etc/cron.weekly/
/etc/cron.monthly/
/var/spool/cron/
/var/spool/cron/crontabs/
```

### Detection Notes

Version 1 is intentionally limited to cron. SSH `authorized_keys` and systemd persistence are future coverage and are not claimed as confirmed detections.

### MITRE ATT&CK Mapping

| Technique | Name |
|---|---|
| T1053 | Scheduled Task/Job |
| T1053.003 | Cron |

### Expected False Positives

- Administrator-created scheduled jobs.
- Configuration-management tools updating approved cron entries.
- Package installation or maintenance modifying cron files.

### Expected False Negatives

- Cron changes outside the monitored paths or log sources.
- Changes missed because journald, auditd, or FIM collection is unavailable.
- Persistence through SSH keys, systemd, or other non-cron mechanisms.

### Test Method

On `ubuntu-target`, edit the user crontab and add a harmless comment to generate a controlled `REPLACE` event:

```bash
crontab -e
crontab -l
```

### Test Status

- Status: Confirmed
- Evidence screenshot: `evidence/screenshots/08-wazuh-alert-rule5.png`
- Log excerpt: `evidence/raw-logs/cron-changes.log`


## Wazuh Deployment Note

The four Sigma files in `detections/sigma/` describe the vendor-neutral detection logic. The two SSH files use Sigma v2 correlations; the sudo-shell and cron rules are ordinary single-event detections aligned to the behaviors tested in this lab.

The deployable and validated Wazuh implementation is consolidated into:

```text
detections/wazuh/local_rules.xml
```

That file contains helper rule `100099` and alert rules `100101`, `100110`, `100120`, and `100130`. Wazuh-native correlation is authoritative for the demonstrated alerts. No discovery-command rule is included because its telemetry coverage was not confirmed.