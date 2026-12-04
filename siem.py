"""Mini SIEM: run detection rules over security logs and build an alert dashboard.

python siem.py --demo                 generate a day of fake logs with hidden incidents, then analyze them
python siem.py --windows 2000         analyze this PC's real Security/System logs (admin terminal needed)
python siem.py --file events.jsonl    analyze your own JSON-lines log
python siem.py --selfcheck
Event format (one JSON object per line): {"time": ISO-8601, "host", "event_id", "user", "ip", "detail"}
"""
import argparse
import html
import json
import random
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).parent
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ---------- loading ----------

def load_jsonl(path):
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            e = json.loads(line)
            e["time"] = datetime.fromisoformat(e["time"])
            events.append(e)
    return sorted(events, key=lambda e: e["time"])


def load_windows(max_events):
    """Read-only export of relevant Windows events through Get-WinEvent."""
    script = (
        f"$e = @(); foreach ($q in @(@{{LogName='Security';Id=4624,4625,4720,4732,1102,4698}}, @{{LogName='System';Id=7045}})) "
        f"{{ try {{ $e += Get-WinEvent -FilterHashtable $q -MaxEvents {max_events} -ErrorAction Stop }} catch {{}} }}; "
        "$e | ForEach-Object { [pscustomobject]@{t=$_.TimeCreated.ToString('o'); id=$_.Id; host=$_.MachineName; xml=$_.ToXml()} } "
        "| ConvertTo-Json -Depth 2 -Compress")
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=600)
    if not p.stdout.strip():
        sys.exit("Couldn't read the Windows event logs. Run this from an admin terminal.")
    raw = json.loads(p.stdout)
    events = []
    for r in raw if isinstance(raw, list) else [raw]:
        data = dict(re.findall(r"<Data Name='(\w+)'>([^<]*)</Data>", r["xml"]))
        ip = data.get("IpAddress", "")
        events.append({"time": datetime.fromisoformat(r["t"][:26]), "host": r["host"], "event_id": r["id"],
                       "user": data.get("TargetUserName") or data.get("SubjectUserName") or "",
                       "ip": "" if ip in ("-", "::1", "127.0.0.1") else ip,
                       "detail": data.get("ServiceName") or data.get("TaskName") or data.get("ProcessName") or ""})
    return sorted(events, key=lambda e: e["time"])


# ---------- demo data ----------

def demo_events(seed=7):
    """A normal workday for three users, with five incidents planted in it."""
    rng = random.Random(seed)
    day = datetime(2026, 11, 20)
    ev = []

    def add(t, eid, user="", ip="", detail="", host="WS-01"):
        ev.append({"time": t, "host": host, "event_id": eid, "user": user, "ip": ip, "detail": detail})
    for user, ip in [("alice", "10.0.0.21"), ("bob", "10.0.0.22"), ("carol", "10.0.0.23")]:
        for _ in range(rng.randint(6, 10)):
            t = day + timedelta(hours=rng.uniform(8, 18))
            if rng.random() < 0.15:
                add(t - timedelta(seconds=20), 4625, user, ip)  # an ordinary typo
            add(t, 4624, user, ip)
    t = day + timedelta(hours=1, minutes=58)  # 1. password spray: one IP, many usernames
    for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "root"]):
        add(t + timedelta(seconds=15 * i), 4625, u, "198.51.100.7")
    t = day + timedelta(hours=2, minutes=13)  # 2. brute force on admin, which then succeeds
    for i in range(30):
        add(t + timedelta(seconds=5 * i), 4625, "admin", "203.0.113.50")
    add(t + timedelta(minutes=3), 4624, "admin", "203.0.113.50")
    add(t + timedelta(minutes=7), 4720, "svc_backup2", "", "created by admin")  # 3. persistence: new admin user
    add(t + timedelta(minutes=8), 4732, "svc_backup2", "", "added to Administrators")
    add(t + timedelta(minutes=10), 7045, "admin", "", "UpdaterSvc")  # 4. new service + scheduled task
    add(t + timedelta(minutes=11), 4698, "admin", "", "\\Microsoft\\Windows\\SyncHelper")
    add(t + timedelta(minutes=17), 1102, "admin")  # 5. covering tracks
    return sorted(ev, key=lambda e: e["time"])


# ---------- detection rules ----------

def detect(events):
    alerts = []

    def alert(rule, sev, time, summary):
        alerts.append({"rule": rule, "severity": sev, "time": time.isoformat(timespec="seconds"), "summary": summary})

    fails = [e for e in events if e["event_id"] == 4625]
    by_pair = defaultdict(list)
    for e in fails:
        by_pair[(e["ip"], e["user"])].append(e["time"])
    for (ip, user), times in by_pair.items():  # R1 brute force
        for i in range(len(times)):
            window = [t for t in times[i:] if t - times[i] <= timedelta(minutes=5)]
            if len(window) >= 5:
                alert("Brute force", "high", times[i],
                      f"{len(window)} failed logons for '{user}' from {ip or 'local'} within 5 minutes")
                break
    by_ip = defaultdict(list)
    for e in fails:
        by_ip[e["ip"]].append(e)
    for ip, es in by_ip.items():  # R2 password spray
        for i in range(len(es)):
            users = {x["user"] for x in es[i:] if x["time"] - es[i]["time"] <= timedelta(minutes=10)}
            if len(users) >= 5:
                alert("Password spray", "high", es[i]["time"], f"{ip} tried {len(users)} different usernames in 10 minutes")
                break
    for e in events:
        eid, t = e["event_id"], e["time"]
        if eid == 4624:
            prior = [f for f in by_ip.get(e["ip"], []) if timedelta(0) < t - f["time"] <= timedelta(minutes=30)]
            if e["ip"] and len(prior) >= 5:  # R3
                alert("Logon after many failures", "critical", t,
                      f"'{e['user']}' logged in from {e['ip']} after {len(prior)} failures: possible compromise")
            if 0 <= t.hour < 5:  # R8
                alert("Off-hours logon", "low", t, f"'{e['user']}' logged in at {t:%H:%M}")
        elif eid == 4720:
            alert("New user account", "medium", t, f"Account '{e['user']}' was created")
        elif eid == 4732 and "admin" in (e["detail"] + e["user"]).lower():  # Windows puts the group name in user
            alert("Added to Administrators", "high", t, f"An account was given admin rights ({e['user']} {e['detail']})".strip())
        elif eid == 7045:
            alert("New service installed", "medium", t, f"Service '{e['detail']}' was installed")
        elif eid == 4698:
            alert("Scheduled task created", "medium", t, f"Task '{e['detail']}' was created")
        elif eid == 1102:
            alert("Audit log cleared", "critical", t, "The security log was wiped, a classic way to hide an attack")
    return sorted(alerts, key=lambda a: a["time"])


# ---------- output ----------

def dashboard(events, alerts, source):
    (ROOT / "alerts.json").write_text(json.dumps(alerts, indent=1), encoding="utf-8")
    e = html.escape
    sev = Counter(a["severity"] for a in alerts)
    hours = Counter(ev["time"].hour for ev in events)
    fail_hours = Counter(ev["time"].hour for ev in events if ev["event_id"] == 4625)
    peak = max(hours.values(), default=1)
    bars = "".join(
        f"<div class=bar title='{h}:00 · {hours[h]} events, {fail_hours[h]} failed logons'>"
        f"<i style='height:{100 * (hours[h] - fail_hours[h]) / peak}%'></i>"
        f"<b style='height:{100 * fail_hours[h] / peak}%'></b><span>{h}</span></div>" for h in range(24))
    cards = "".join(f"<div class='card {s}'><div>{sev[s]}</div>{s}</div>" for s in SEV_ORDER)
    rows = "".join(f"<tr class={a['severity']}><td>{a['time'].replace('T', ' ')}</td><td>{a['severity']}</td>"
                   f"<td>{e(a['rule'])}</td><td>{e(a['summary'])}</td></tr>"
                   for a in sorted(alerts, key=lambda a: (SEV_ORDER[a["severity"]], a["time"])))
    page = f"""<!doctype html><meta charset=utf-8><title>Mini SIEM</title>
<style>body{{font:14px/1.5 system-ui;background:#0f1115;color:#e6e6e6;max-width:1000px;margin:32px auto;padding:0 20px}}
small{{color:#8a8f98}} .cards{{display:flex;gap:12px;margin:20px 0}} .card{{flex:1;background:#181b21;border-radius:8px;padding:12px;color:#8a8f98}}
.card div{{font-size:28px;font-weight:700;color:#e6e6e6}} .card.critical div{{color:#ff6369}} .card.high div{{color:#f5a524}}
.chart{{display:flex;align-items:flex-end;height:140px;gap:3px;background:#181b21;border-radius:8px;padding:10px 10px 22px}}
.bar{{flex:1;height:100%;display:flex;flex-direction:column-reverse;position:relative}} .bar i{{background:#3e6fd8}} .bar b{{background:#e5484d}}
.bar span{{position:absolute;bottom:-18px;width:100%;text-align:center;font-size:10px;color:#8a8f98}}
table{{border-collapse:collapse;width:100%;margin-top:20px}} td{{padding:7px 10px;border-bottom:1px solid #23262d}}
tr.critical td:nth-child(2){{color:#ff6369;font-weight:700}} tr.high td:nth-child(2){{color:#f5a524}}</style>
<h1>Mini SIEM</h1><small>Source: {e(source)} · {len(events)} events · {len(alerts)} alerts · built {datetime.now():%Y-%m-%d %H:%M}</small>
<div class=cards>{cards}</div>
<h3>Events per hour <small>(blue = normal, red = failed logons)</small></h3><div class=chart>{bars}</div>
<h3>Alerts</h3><table>{rows or '<tr><td>No alerts.</td></tr>'}</table>"""
    (ROOT / "dashboard.html").write_text(page, encoding="utf-8")


def selfcheck():
    alerts = detect(demo_events())
    rules = Counter(a["rule"] for a in alerts)
    for r in ["Brute force", "Password spray", "Logon after many failures", "New user account", "Added to Administrators",
              "New service installed", "Scheduled task created", "Audit log cleared"]:
        assert rules[r] >= 1, f"missed: {r} ({dict(rules)})"
    assert not any(a["rule"] == "Brute force" and "alice" in a["summary"] for a in alerts), "normal typos shouldn't alert"
    print(f"selfcheck passed ({len(alerts)} alerts on demo data)")


def main():
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--demo", action="store_true")
    src.add_argument("--windows", type=int, metavar="N", help="read up to N recent events per log")
    src.add_argument("--file")
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args()
    if a.selfcheck:
        return selfcheck()
    if a.demo:
        events, source = demo_events(), "demo data (fake incidents planted)"
        (ROOT / "demo_events.jsonl").write_text("\n".join(json.dumps({**ev, "time": ev["time"].isoformat()}) for ev in events),
                                               encoding="utf-8")
    elif a.windows:
        events, source = load_windows(a.windows), "this PC's Windows event logs"
    elif a.file:
        events, source = load_jsonl(a.file), a.file
    else:
        return ap.print_help()
    alerts = detect(events)
    dashboard(events, alerts, source)
    for al in sorted(alerts, key=lambda x: SEV_ORDER[x["severity"]]):
        print(f"{al['severity']:9} {al['time']}  {al['rule']}: {al['summary']}")
    print(f"\n{len(alerts)} alerts from {len(events)} events. Open {ROOT / 'dashboard.html'}")


if __name__ == "__main__":
    main()
