# Smart Firewall - Blocked / Rate-Limited IP Report

> Offline simulation on **labelled synthetic data**. No real traffic, no real firewall was changed. All actions below are suggestions for human review.

- Synthetic records analysed: **1408**
- Distinct source IPs profiled: **17**
- Suggested block: **2**, rate-limit: **2**, allow: **13**

## Flagged IPs

### 198.51.100.99 - BLOCK (risk score 100)
- Country (synthetic): PK | connections: 180 | distinct ports: 180 | failed: 180 (100%) | peak/min: 29 | off-hours: 0%
- First seen 2026-12-20 10:00:02, last seen 2026-12-20 10:07:26
- Reasons:
  - contacted 180 distinct destination ports (port-scanning pattern; normal users here use <10)
  - high failure ratio 100% over 180 connections
  - burst rate 29 connections/minute
  - very small mean payload (81.0 bytes) across 180 connections (probe-like)

### 203.0.113.77 - BLOCK (risk score 50)
- Country (synthetic): AE | connections: 140 | distinct ports: 2 | failed: 138 (99%) | peak/min: 13 | off-hours: 0%
- First seen 2026-12-20 12:00:12, last seen 2026-12-20 12:17:14
- Reasons:
  - 138 failed attempts, 100% to admin ports (SSH/RDP) -- brute-force pattern

### 198.51.100.200 - RATE_LIMIT (risk score 45)
- Country (synthetic): XX | connections: 55 | distinct ports: 4 | failed: 36 (66%) | peak/min: 6 | off-hours: 100%
- First seen 2026-12-20 02:15:39, last seen 2026-12-20 02:32:36
- Reasons:
  - high failure ratio 66% over 55 connections
  - rare/unidentified geo (XX, 3.9% of traffic) combined with 100% off-hours activity and admin-port use

### 203.0.113.201 - RATE_LIMIT (risk score 45)
- Country (synthetic): UNKNOWN | connections: 55 | distinct ports: 4 | failed: 38 (69%) | peak/min: 5 | off-hours: 100%
- First seen 2026-12-20 02:15:28, last seen 2026-12-20 02:36:16
- Reasons:
  - high failure ratio 69% over 55 connections
  - rare/unidentified geo (UNKNOWN, 3.9% of traffic) combined with 100% off-hours activity and admin-port use

## Allowed IPs (summary)

- 192.168.10.11 (PK): 61 connections, 4 ports, score 0
- 192.168.10.12 (PK): 92 connections, 4 ports, score 0
- 192.168.10.13 (GB): 102 connections, 4 ports, score 0
- 192.168.10.14 (GB): 63 connections, 4 ports, score 0
- 192.168.10.15 (PK): 68 connections, 4 ports, score 0
- 192.168.10.16 (PK): 95 connections, 4 ports, score 0
- 192.168.10.17 (PK): 63 connections, 4 ports, score 0
- 192.168.10.18 (AE): 67 connections, 4 ports, score 0
- 192.168.10.19 (AE): 64 connections, 4 ports, score 0
- 192.168.10.20 (PK): 96 connections, 4 ports, score 0
- 198.51.100.23 (GB): 61 connections, 4 ports, score 0
- 203.0.113.10 (GB): 74 connections, 4 ports, score 0
- 203.0.113.11 (PK): 72 connections, 4 ports, score 0

## Evaluation vs synthetic ground truth

- True positives: 4 | False positives: 0 | False negatives: 0 | True negatives: 13

| IP | Ground truth (synthetic label) | Suggested | Score |
|---|---|---|---|
| 198.51.100.99 | port_scanner | block | 100 |
| 203.0.113.77 | brute_forcer | block | 50 |
| 198.51.100.200 | suspicious_country | rate_limit | 45 |
| 203.0.113.201 | suspicious_country | rate_limit | 45 |
| 192.168.10.11 | normal | allow | 0 |
| 192.168.10.12 | normal | allow | 0 |
| 192.168.10.13 | normal | allow | 0 |
| 192.168.10.14 | normal | allow | 0 |
| 192.168.10.15 | normal | allow | 0 |
| 192.168.10.16 | normal | allow | 0 |
| 192.168.10.17 | normal | allow | 0 |
| 192.168.10.18 | normal | allow | 0 |
| 192.168.10.19 | normal | allow | 0 |
| 192.168.10.20 | normal | allow | 0 |
| 198.51.100.23 | normal | allow | 0 |
| 203.0.113.10 | normal | allow | 0 |
| 203.0.113.11 | normal | allow | 0 |

Note: perfect scores on self-generated synthetic data do not prove real-world accuracy. See README 'Honest limits'.
