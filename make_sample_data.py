#!/usr/bin/env python3
"""Genere un jeu de donnees FICTIF (events.csv) pour tester le detecteur et
pour publier un exemple sans exposer de vrais journaux.
Les adresses IP viennent des plages reservees a la documentation (RFC 5737)."""
import csv
import random
from datetime import datetime, timedelta

random.seed(42)
start = datetime(2026, 12, 1, 8, 0, 0)
rows = []

def add(t, eid, user, ip, ltype):
    rows.append({"time": t.isoformat(timespec="seconds"), "event_id": eid,
                 "user": user, "ip": ip, "logon_type": ltype})

# Activite normale : connexions reussies, quelques fautes de frappe isolees
for day in range(5):
    for user in ("alice", "bob", "carol"):
        t = start + timedelta(days=day, minutes=random.randint(0, 90))
        add(t, 4624, user, "-", "2")
        if random.random() < 0.4:
            add(t - timedelta(minutes=2), 4625, user, "-", "2")

# Bruit systeme (doit etre ignore)
for i in range(10):
    add(start + timedelta(minutes=i * 20), 4624, "SYSTEM", "-", "5")
    add(start + timedelta(minutes=i * 20), 4624, "DWM-1", "-", "2")

# Attaque : force brute sur "admin" depuis 203.0.113.50, puis succes
t0 = datetime(2026, 12, 3, 2, 14, 0)
for i in range(22):
    add(t0 + timedelta(seconds=i * 8), 4625, "admin", "203.0.113.50", "3")
add(t0 + timedelta(seconds=22 * 8 + 15), 4624, "admin", "203.0.113.50", "3")

# Attaque lente sans succes : "svc_backup" depuis 198.51.100.7
t1 = datetime(2026, 12, 4, 14, 30, 0)
for i in range(7):
    add(t1 + timedelta(minutes=i * 3), 4625, "svc_backup", "198.51.100.7", "3")

rows.sort(key=lambda r: r["time"])
with open("sample_events.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["time", "event_id", "user", "ip", "logon_type"])
    w.writeheader()
    w.writerows(rows)
print(f"sample_events.csv genere : {len(rows)} evenements (donnees fictives)")
