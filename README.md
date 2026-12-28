# Smart Firewall — Behaviour-Based Rule Suggestion (Offline Demo)

A defensive, educational simulation: it generates **labelled synthetic**
network traffic, learns a behaviour profile for each source IP, and
suggests **allow / rate-limit / block** rules with human-readable reasons.

> **Simulation only.** This program never runs `iptables`/nftables, never
> opens sockets, never captures real traffic, and never changes any system
> or firewall setting. Exported rules are commented text suggestions for a
> human administrator to review. All IPs are private/documentation ranges
> and the "suspicious country" pattern uses fictional codes (`XX`,
> `UNKNOWN`) — geography alone is never treated as proof of malice.

## What it does

1. **Generates** labelled synthetic traffic (`output/traffic_log.csv`):
   normal office users, a port scanner (many distinct ports, tiny
   payloads), a brute forcer (repeated failed SSH/RDP attempts), and a
   suspicious pattern (rare/unidentified geo + off-hours + admin ports).
2. **Profiles** each IP without reading the ground-truth label: connection
   volume, distinct destination ports, failure ratio, admin-port share,
   payload mean/std (numpy), peak connections/minute, off-hours ratio,
   and geo rarity relative to the observed baseline.
3. **Decides** with transparent scoring rules and explains every decision.
4. **Reports**: blocked/rate-limited IP report (Markdown + HTML), a text
   rule export (iptables-style, commented, suggestion only), and an
   evaluation against the synthetic ground truth.

## Run it (offline, Python 3 + numpy)

```bash
cd smart-firewall
python3 main.py
```

Outputs appear in `output/`: `traffic_log.csv`, `blocked_ip_report.md`,
`blocked_ip_report.html`, `suggested_rules.txt`, `evaluation.json`.

## Files

| File | Purpose |
|---|---|
| `traffic_generator.py` | Labelled synthetic traffic generation |
| `analyzer.py` | Per-IP profiling + explainable scoring |
| `main.py` | Pipeline, reports, rule export, evaluation |
| `PROPOSAL.md` | Final-year-project style proposal |

## Honest limits

- Data is **self-generated synthetic**; perfect detection here does **not**
  prove real-world accuracy. Real traffic is noisier, encrypted, NAT-shared
  (many users behind one IP), and attackers adapt.
- Scoring is rule-based with hand-set thresholds, not a trained ML model;
  thresholds would need tuning and validation on real, consented logs.
- No packet capture, no deep packet inspection, no live enforcement.
- Geo rarity is a weak signal and is only scored in combination with
  off-hours/admin-port behaviour, to avoid blocking legitimate travellers.
- A human must review every suggested rule before any real use; blocking
  the wrong IP can lock out legitimate users.
