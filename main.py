"""
Smart Firewall (offline simulation demo) -- entry point.

Pipeline: generate labelled SYNTHETIC traffic -> profile each IP ->
suggest allow / rate-limit / block with reasons -> write reports and a
text rule export -> evaluate suggestions against the synthetic ground
truth (labels are used ONLY for this final evaluation step).

SAFETY: This program never runs iptables/nftables, never opens sockets,
and never changes any system or firewall setting. The exported rules
are commented text suggestions for a human administrator to review.
"""
import csv
import html
import json
import os
from collections import Counter

from analyzer import analyse
from traffic_generator import generate, write_csv

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")


def evaluate(rows, results):
    """Compare suggested action per IP with the synthetic ground truth."""
    truth = {}
    for r in rows:  # majority label per IP
        truth.setdefault(r["src_ip"], Counter())[r["label"]] += 1
    truth = {ip: c.most_common(1)[0][0] for ip, c in truth.items()}
    tp = fp = fn = tn = 0
    per_ip = []
    for res in results:
        label = truth[res["ip"]]
        flagged = res["action"] in ("block", "rate_limit")
        malicious = label != "normal"
        tp += flagged and malicious
        fp += flagged and not malicious
        fn += (not flagged) and malicious
        tn += (not flagged) and not malicious
        per_ip.append({"ip": res["ip"], "ground_truth": label,
                       "suggested_action": res["action"],
                       "risk_score": res["risk_score"]})
    return {"true_positives": tp, "false_positives": fp,
            "false_negatives": fn, "true_negatives": tn, "per_ip": per_ip}


def write_reports(results, evaluation, n_records):
    flagged = [r for r in results if r["action"] != "allow"]
    allowed = [r for r in results if r["action"] == "allow"]

    # ---- Markdown blocked-IP report -------------------------------------
    md = ["# Smart Firewall - Blocked / Rate-Limited IP Report",
          "",
          "> Offline simulation on **labelled synthetic data**. "
          "No real traffic, no real firewall was changed. "
          "All actions below are suggestions for human review.",
          "",
          f"- Synthetic records analysed: **{n_records}**",
          f"- Distinct source IPs profiled: **{len(results)}**",
          f"- Suggested block: **{sum(r['action']=='block' for r in results)}**, "
          f"rate-limit: **{sum(r['action']=='rate_limit' for r in results)}**, "
          f"allow: **{len(allowed)}**",
          "",
          "## Flagged IPs", ""]
    for r in flagged:
        md += [f"### {r['ip']} - {r['action'].upper()} (risk score {r['risk_score']})",
               f"- Country (synthetic): {r['country']} | connections: "
               f"{r['connections']} | distinct ports: {r['distinct_ports']} | "
               f"failed: {r['failed']} ({r['failed_ratio']:.0%}) | "
               f"peak/min: {r['peak_per_minute']} | off-hours: "
               f"{r['off_hours_ratio']:.0%}",
               f"- First seen {r['first_seen']}, last seen {r['last_seen']}",
               "- Reasons:"]
        md += [f"  - {reason}" for reason in r["reasons"]]
        md.append("")
    md += ["## Allowed IPs (summary)", ""]
    md += [f"- {r['ip']} ({r['country']}): {r['connections']} connections, "
           f"{r['distinct_ports']} ports, score {r['risk_score']}"
           for r in allowed]
    md += ["", "## Evaluation vs synthetic ground truth", "",
           f"- True positives: {evaluation['true_positives']} | "
           f"False positives: {evaluation['false_positives']} | "
           f"False negatives: {evaluation['false_negatives']} | "
           f"True negatives: {evaluation['true_negatives']}",
           "", "| IP | Ground truth (synthetic label) | Suggested | Score |",
           "|---|---|---|---|"]
    md += [f"| {p['ip']} | {p['ground_truth']} | {p['suggested_action']} "
           f"| {p['risk_score']} |" for p in evaluation["per_ip"]]
    md += ["", "Note: perfect scores on self-generated synthetic data do "
           "not prove real-world accuracy. See README 'Honest limits'."]
    with open(os.path.join(OUT, "blocked_ip_report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")

    # ---- HTML report -----------------------------------------------------
    rows_html = "".join(
        f"<tr><td>{html.escape(r['ip'])}</td><td>{r['action']}</td>"
        f"<td>{r['risk_score']}</td><td>{r['connections']}</td>"
        f"<td>{r['distinct_ports']}</td><td>{r['failed']}</td>"
        f"<td>{html.escape('; '.join(r['reasons']))}</td></tr>"
        for r in results)
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Smart Firewall - IP Report (simulation)</title>
<style>body{{font-family:sans-serif;margin:2em}}table{{border-collapse:collapse}}
td,th{{border:1px solid #999;padding:6px;text-align:left}}</style></head>
<body><h1>Smart Firewall - IP Report (offline simulation)</h1>
<p>Labelled synthetic data only. No real firewall was changed;
actions are suggestions for human review.</p>
<p>Records: {n_records} | IPs profiled: {len(results)} |
Flagged: {len(flagged)} | Allowed: {len(allowed)}</p>
<table><tr><th>IP</th><th>Suggested action</th><th>Risk score</th>
<th>Connections</th><th>Distinct ports</th><th>Failed</th><th>Reasons</th></tr>
{rows_html}</table></body></html>"""
    with open(os.path.join(OUT, "blocked_ip_report.html"), "w", encoding="utf-8") as f:
        f.write(doc)

    # ---- Text rule export (suggestion only, never applied) --------------
    lines = ["# Suggested firewall rules - TEXT EXPORT ONLY",
             "# Generated from labelled SYNTHETIC data in an offline simulation.",
             "# This file was NOT applied. Review manually before any use.",
             "# iptables-style syntax shown for illustration only.", ""]
    for r in flagged:
        verb = "DROP" if r["action"] == "block" else "RATE-LIMIT (review manually)"
        lines.append(f"# {r['ip']} -> {r['action']} (score {r['risk_score']}): "
                     + "; ".join(r["reasons"]))
        if r["action"] == "block":
            lines.append(f"# iptables -A INPUT -s {r['ip']} -j DROP   # {verb}")
        else:
            lines.append(f"# iptables -A INPUT -s {r['ip']} -m limit "
                         f"--limit 10/min -j ACCEPT   # {verb}, then DROP excess")
        lines.append("")
    lines.append(f"# {len(allowed)} IPs suggested ALLOW (no rule needed).")
    with open(os.path.join(OUT, "suggested_rules.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    with open(os.path.join(OUT, "evaluation.json"), "w", encoding="utf-8") as f:
        json.dump(evaluation, f, indent=2)


def main():
    os.makedirs(OUT, exist_ok=True)
    rows = generate()
    write_csv(rows, os.path.join(OUT, "traffic_log.csv"))

    # Analyser input excludes the label column by design.
    unlabelled = [{k: v for k, v in r.items() if k != "label"} for r in rows]
    results = analyse(unlabelled)
    evaluation = evaluate(rows, results)
    write_reports(results, evaluation, len(rows))

    print(f"Synthetic records: {len(rows)} | IPs profiled: {len(results)}")
    for r in results:
        if r["action"] != "allow":
            print(f"FLAGGED {r['ip']:<16} {r['action']:<11} score={r['risk_score']:<4} "
                  + "; ".join(r["reasons"]))
    print(f"Allowed: {sum(r['action']=='allow' for r in results)} IPs")
    print("Evaluation vs synthetic ground truth: "
          f"TP={evaluation['true_positives']} FP={evaluation['false_positives']} "
          f"FN={evaluation['false_negatives']} TN={evaluation['true_negatives']}")
    print("Reports written to output/ (traffic_log.csv, blocked_ip_report.md/.html, "
          "suggested_rules.txt, evaluation.json)")
    print("Simulation only: no firewall or system setting was changed.")


if __name__ == "__main__":
    main()
