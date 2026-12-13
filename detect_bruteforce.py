#!/usr/bin/env python3
"""Detection simple de tentatives de force brute a partir d'evenements
de connexion Windows (4624 = succes, 4625 = echec) exportes en CSV.

Colonnes attendues : time, event_id, user, ip, logon_type
Usage : python detect_bruteforce.py events.csv --threshold 5 --window 10 --report report.md
"""
import argparse
import csv
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Comptes techniques Windows qui generent du bruit
IGNORED_USERS = {
    "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", "",
    # Noms affiches par Windows en francais
    "SYSTÈME", "SERVICE LOCAL", "SERVICE RÉSEAU", "OUVERTURE DE SESSION ANONYME",
}

# Types de connexion Windows (champ LogonType)
LOGON_TYPES = {
    "2": "interactive (locale)", "3": "reseau", "4": "batch", "5": "service",
    "7": "deverrouillage", "10": "bureau a distance (RDP)", "11": "en cache",
}


def is_noise(user: str) -> bool:
    u = (user or "").strip()
    return (
        u.upper() in IGNORED_USERS
        or u.endswith("$")                       # comptes machine
        or u.upper().startswith(("DWM-", "UMFD-"))
    )


def load_events(path: str) -> list:
    events = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            try:
                events.append({
                    "time": datetime.fromisoformat(row["time"]),
                    "event_id": int(row["event_id"]),
                    "user": (row.get("user") or "").strip(),
                    "ip": (row.get("ip") or "-").strip() or "-",
                    "logon_type": (row.get("logon_type") or "").strip(),
                })
            except (KeyError, ValueError) as err:
                print(f"[!] Ligne ignoree ({err}): {row}", file=sys.stderr)
    events.sort(key=lambda e: e["time"])
    return events


def find_alerts(events: list, threshold: int, window: timedelta) -> list:
    """Regroupe les echecs (meme compte, meme source) separes de moins de
    `window`. Un groupe d'au moins `threshold` echecs genere une alerte.
    Si une connexion reussie suit sur le meme compte, la severite monte."""
    failures = defaultdict(list)
    successes = defaultdict(list)
    for e in events:
        if is_noise(e["user"]):
            continue
        if e["event_id"] == 4625:
            failures[(e["user"], e["ip"])].append((e["time"], e["logon_type"]))
        elif e["event_id"] == 4624:
            successes[e["user"]].append(e["time"])

    alerts = []
    for (user, ip), items in failures.items():
        items.sort()
        cluster = [items[0]]
        for item in items[1:] + [None]:
            if item is not None and item[0] - cluster[-1][0] <= window:
                cluster.append(item)
                continue
            if len(cluster) >= threshold:
                last = cluster[-1][0]
                success_after = any(last <= s <= last + window for s in successes.get(user, []))
                types = sorted({LOGON_TYPES.get(lt, lt or "?") for _, lt in cluster})
                alerts.append({
                    "user": user,
                    "ip": ip,
                    "count": len(cluster),
                    "first": cluster[0][0],
                    "last": last,
                    "types": ", ".join(types),
                    "success_after": success_after,
                    "severity": "ELEVEE" if success_after else "MOYENNE",
                })
            if item is not None:
                cluster = [item]
    alerts.sort(key=lambda a: a["first"])
    return alerts


def build_report(events: list, alerts: list, threshold: int, window_min: int) -> str:
    fails = [e for e in events if e["event_id"] == 4625 and not is_noise(e["user"])]
    top_ips = Counter(e["ip"] for e in fails).most_common(5)
    top_users = Counter(e["user"] for e in fails).most_common(5)

    lines = [
        "# Rapport de detection : tentatives de force brute",
        "",
        f"- Evenements analyses : {len(events)}",
        f"- Echecs de connexion (hors comptes techniques) : {len(fails)}",
        f"- Regle : au moins {threshold} echecs, meme compte et meme source, "
        f"espaces de moins de {window_min} min",
        f"- Alertes : {len(alerts)}",
        "",
    ]
    if alerts:
        lines += ["## Alertes", "",
                  "| Severite | Compte | Source | Type de connexion | Echecs | Debut | Fin | Connexion reussie ensuite |",
                  "|---|---|---|---|---|---|---|---|"]
        for a in alerts:
            lines.append(
                f"| {a['severity']} | {a['user']} | {a['ip']} | {a['types']} | {a['count']} | "
                f"{a['first']:%Y-%m-%d %H:%M:%S} | {a['last']:%Y-%m-%d %H:%M:%S} | "
                f"{'OUI' if a['success_after'] else 'non'} |"
            )
        lines.append("")
    lines += ["## Sources les plus actives (echecs)", ""]
    lines += [f"- {ip} : {n}" for ip, n in top_ips] or ["- aucun"]
    lines += ["", "## Comptes les plus cibles (echecs)", ""]
    lines += [f"- {u} : {n}" for u, n in top_users] or ["- aucun"]
    lines += ["", "## Pistes de reponse", "",
              "- Severite ELEVEE : verifier le compte, reinitialiser le mot de passe, "
              "examiner l'activite apres la connexion reussie.",
              "- Severite MOYENNE : verifier la source, envisager un blocage ou un verrouillage de compte.",
              "- Type interactive (locale) : peut etre l'utilisateur lui-meme (fautes de saisie). "
              "Type reseau ou RDP : plus preoccupant, a examiner en priorite.",
              ""]
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("csv_file")
    p.add_argument("--threshold", type=int, default=5, help="nombre minimal d'echecs (defaut : 5)")
    p.add_argument("--window", type=int, default=10, help="ecart max entre echecs, en minutes (defaut : 10)")
    p.add_argument("--report", help="fichier de rapport Markdown a ecrire")
    args = p.parse_args()

    events = load_events(args.csv_file)
    alerts = find_alerts(events, args.threshold, timedelta(minutes=args.window))
    report = build_report(events, alerts, args.threshold, args.window)

    print(report)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[+] Rapport ecrit dans {args.report}")


if __name__ == "__main__":
    main()
