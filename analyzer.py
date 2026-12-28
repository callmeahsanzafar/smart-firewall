"""
Per-IP behaviour profiling and explainable rule suggestion.

The analyser deliberately does NOT read the ground-truth `label` column.
It builds a behavioural profile per source IP (volume, distinct ports,
failure ratio, payload statistics with numpy, peak rate, off-hours
share, geo rarity relative to the observed baseline) and then applies
transparent, auditable scoring rules. Every suggested action carries a
human-readable reason so an administrator can review it before acting.

Simulation only: nothing here changes any real firewall or system.
"""
from collections import Counter, defaultdict
from datetime import datetime

import numpy as np

ADMIN_PORTS = {22, 3389, 8080}


def build_profiles(rows):
    """rows: list of dicts without using `label`. Returns {ip: profile}."""
    by_ip = defaultdict(list)
    country_counts = Counter(r["country"] for r in rows)
    total = len(rows)
    for r in rows:
        by_ip[r["src_ip"]].append(r)

    profiles = {}
    for ip, recs in by_ip.items():
        times = sorted(datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S")
                       for r in recs)
        ports = [int(r["dst_port"]) for r in recs]
        sizes = np.array([float(r["bytes"]) for r in recs])
        failed = sum(1 for r in recs if r["status"] == "failed")
        # Peak connections in any 60-second window (two pointers).
        peak, j = 0, 0
        for i, t in enumerate(times):
            while (t - times[j]).total_seconds() > 60:
                j += 1
            peak = max(peak, i - j + 1)
        off_hours = sum(1 for t in times if t.hour < 6 or t.hour >= 22)
        country = Counter(r["country"] for r in recs).most_common(1)[0][0]
        profiles[ip] = {
            "ip": ip,
            "connections": len(recs),
            "distinct_ports": len(set(ports)),
            "admin_port_share": round(
                sum(1 for p in ports if p in ADMIN_PORTS) / len(ports), 3),
            "failed": failed,
            "failed_ratio": round(failed / len(recs), 3),
            "mean_bytes": round(float(np.mean(sizes)), 1),
            "std_bytes": round(float(np.std(sizes)), 1),
            "peak_per_minute": peak,
            "off_hours_ratio": round(off_hours / len(recs), 3),
            "country": country,
            "country_share_of_traffic": round(country_counts[country] / total, 4),
            "first_seen": times[0].strftime("%Y-%m-%d %H:%M:%S"),
            "last_seen": times[-1].strftime("%Y-%m-%d %H:%M:%S"),
        }
    return profiles


def decide(profile):
    """
    Explainable scoring. Returns (action, score, [reasons]).
    action in {allow, rate_limit, block} -- all are SUGGESTIONS only.
    """
    p, score, reasons = profile, 0, []

    if p["distinct_ports"] >= 25:
        score += 50
        reasons.append(
            f"contacted {p['distinct_ports']} distinct destination ports "
            f"(port-scanning pattern; normal users here use <10)")
    if p["failed"] >= 50 and p["admin_port_share"] >= 0.5:
        score += 50
        reasons.append(
            f"{p['failed']} failed attempts, {p['admin_port_share']:.0%} "
            f"to admin ports (SSH/RDP) -- brute-force pattern")
    elif p["failed_ratio"] >= 0.5 and p["connections"] >= 30:
        score += 25
        reasons.append(
            f"high failure ratio {p['failed_ratio']:.0%} over "
            f"{p['connections']} connections")
    if p["peak_per_minute"] >= 20:
        score += 15
        reasons.append(f"burst rate {p['peak_per_minute']} connections/minute")
    # Geo is a weak signal on its own: it only adds score when combined
    # with off-hours + admin-port behaviour, to avoid blocking people
    # merely for where they are.
    rare_geo = p["country_share_of_traffic"] < 0.02 or p["country"] in ("XX", "UNKNOWN")
    if rare_geo and p["off_hours_ratio"] >= 0.5 and p["admin_port_share"] >= 0.3:
        # Deliberately below the block threshold on its own: combined with
        # a high failure ratio this lands in rate-limit/review territory,
        # not an automatic block.
        score += 20
        reasons.append(
            f"rare/unidentified geo ({p['country']}, "
            f"{p['country_share_of_traffic']:.1%} of traffic) combined with "
            f"{p['off_hours_ratio']:.0%} off-hours activity and admin-port use")
    if p["mean_bytes"] < 200 and p["connections"] >= 50:
        score += 10
        reasons.append(
            f"very small mean payload ({p['mean_bytes']} bytes) across "
            f"{p['connections']} connections (probe-like)")

    if score >= 50:
        action = "block"
    elif score >= 25:
        action = "rate_limit"
    else:
        action = "allow"
        if not reasons:
            reasons.append("behaviour within learned normal profile")
    return action, score, reasons


def analyse(rows):
    profiles = build_profiles(rows)
    results = []
    for ip, profile in sorted(profiles.items()):
        action, score, reasons = decide(profile)
        results.append({**profile, "action": action,
                        "risk_score": score, "reasons": reasons})
    return sorted(results, key=lambda r: -r["risk_score"])
