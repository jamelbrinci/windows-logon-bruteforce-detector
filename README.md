# Windows Logon Brute-Force Detector

Personal learning project (home lab, no production data).

**FR :** petit détecteur en Python qui analyse les événements de connexion Windows
(4624 = succès, 4625 = échec) et signale les tentatives de force brute, avec une
sévérité plus élevée quand une connexion réussie suit une série d'échecs.
Le rapport généré est en français.

## Goal
Practice log analysis and detection logic, the kind of first-level triage done in a SOC:
turn raw authentication events into a short, prioritised alert report.

## Repository content
| File | Purpose |
|---|---|
| `export_logs.ps1` | Exports Security events 4624/4625 from a Windows machine to `events.csv` |
| `detect_bruteforce.py` | Detection logic and Markdown report |
| `make_sample_data.py` | Generates a fictitious data set (`sample_events.csv`) |
| `sample_events.csv`, `sample_report.md` | Fictitious example input and output |

## How it works
1. `export_logs.ps1` exports Security events 4624/4625 from my own Windows machine
   (PowerShell as administrator) to `events.csv`.
2. `detect_bruteforce.py` groups failed logons by account and source. Failures that are
   less than N minutes apart form a cluster. A cluster of at least M failures raises an alert.
3. If a successful logon on the same account follows the cluster, severity goes from
   MEDIUM to HIGH (possible compromised account).
4. Each alert shows the logon type (interactive/local, network, RDP...), which helps tell
   a local typing mistake from a network attack.
5. A Markdown report is generated with the alerts, the most active sources and the most
   targeted accounts.

Technical accounts are ignored: SYSTEM / Système, LOCAL SERVICE / SERVICE LOCAL,
NETWORK SERVICE / SERVICE RÉSEAU, machine accounts ending with `$`, `DWM-*`, `UMFD-*`.
Standard library only, so it runs on a modest laptop.

## Usage
```
python make_sample_data.py                      # fictitious data set
python detect_bruteforce.py sample_events.csv --threshold 5 --window 10 --report sample_report.md
```
With real data: run `export_logs.ps1` in an administrator PowerShell, then
`python detect_bruteforce.py events.csv --report report.md`.

## Example result (fictitious data)
See `sample_report.md`: one HIGH alert (22 failures on `admin` followed by a successful
logon) and one MEDIUM alert (slow attempt on `svc_backup`). IP addresses come from the
documentation ranges reserved by RFC 5737.

## My own test
Run on my own Windows 10 laptop (French locale) on 13 December 2026, over the last 7 days
of Security events: 1,063 logon events analysed. I deliberately entered 6 wrong passwords
at the lock screen, then logged in normally.

Result: 6 failed logons (technical accounts excluded) and 1 HIGH alert (6 failures from the
local source, followed by a successful logon within 10 minutes). This is the expected
outcome, since I generated the failures myself.

What I learned and changed:
- French Windows displays system accounts as "Système" or "SERVICE LOCAL". My first version
  only knew the English names, so I added the French ones.
- A HIGH alert alone does not say whether the activity is malicious. I added a logon-type
  column so a local typing mistake can be told apart from a network or RDP attack.

## Limitations
- Rule-based, with fixed thresholds: no behavioural or statistical analysis.
- Failed logons without a source IP (local logons) are grouped under "-".
- Not a replacement for a SIEM; it is a learning exercise.
- Works on events exported as CSV, not in real time.
- A slow attacker (one attempt per hour) stays under the threshold.

## Privacy
Never publish real logs: they contain account names and machine details.
Only the fictitious sample data is committed to this repository
(`events.csv` and `report.md` are excluded by `.gitignore`).

## Possible next steps
- Detect password spraying (one source, many accounts).
- Add detection of logons outside working hours.
- Send the same events to a SIEM (for example Wazuh) and compare the results.

## License
MIT, see `LICENSE`.
