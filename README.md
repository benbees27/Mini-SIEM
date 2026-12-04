# Mini SIEM

A small version of the tools security teams use to watch logs (a SIEM). It runs detection rules over login and system events, raises alerts by severity, and builds `dashboard.html` with an hourly timeline and an alert table.

```
python siem.py --demo               # a fake workday with 5 hidden incidents; can you spot them on the dashboard?
python siem.py --windows 2000       # your PC's real Security/System logs (admin terminal needed)
python siem.py --file my_log.jsonl  # your own log, one JSON event per line
python siem.py --selfcheck
```

| Rule | Severity | Fires when |
|---|---|---|
| Brute force | high | 5+ failed logons for one user from one IP within 5 minutes |
| Password spray | high | One IP fails on 5+ different usernames within 10 minutes |
| Logon after many failures | critical | A login succeeds from an IP that just failed 5+ times |
| Added to Administrators | high | An account gets admin rights |
| Audit log cleared | critical | Someone wipes the security log |
| New user account / service / scheduled task | medium | Common ways attackers stay on a machine |
| Off-hours logon | low | A successful login between midnight and 5 am |

The demo tells a full attack story: a password spray, a brute force that succeeds, a new admin account, a planted service and scheduled task, then the log getting wiped.

Uses only the Python standard library. Reading the real Windows logs is read-only.
