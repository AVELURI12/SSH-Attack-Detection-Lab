# Screenshot evidence

This directory contains the nine curated screenshots for the documented attack chain.

1. `01-attack-bruteforce-terminal.png` — controlled SSH failures from Kali
2. `02-wazuh-alert-100101.png` — correlated brute-force alert
3. `03-attack-successful-login.png` — successful SSH access after failures
4. `04-wazuh-alert-100110.png` — successful-login correlation alert
5. `05-attack-privesc-sudo.png` — controlled `sudo /bin/bash` action
6. `06-wazuh-alert-rule4.png` — suspicious sudo alert (`100120`)
7. `07-attack-persistence-cronjob.png` — controlled crontab-modification simulation
8. `08-wazuh-alert-rule5.png` — cron modification alert (`100130`)
9. `09-wazuh-dashboard-full-timeline.png` — full Wazuh attack-chain timeline

The terminal screenshots were captured during controlled repetitions and may not share the exact timestamps of the representative Wazuh alerts. The raw logs and JSON exports are the authoritative timestamped evidence.
