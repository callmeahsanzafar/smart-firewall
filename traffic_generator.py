"""
Synthetic traffic generator for the Smart Firewall demo.

IMPORTANT: Every record produced here is SYNTHETIC and LABELLED as such.
IP addresses use documentation / private ranges, country codes for the
"suspicious" pattern are fictional placeholders (XX / UNKNOWN), and no
real network traffic is captured or touched. This is for defensive
education and offline simulation only.
"""
import csv
import random
from datetime import datetime, timedelta

# Baseline (normal) countries seen in this synthetic environment.
NORMAL_COUNTRIES = ["PK", "PK", "PK", "AE", "GB"]
NORMAL_IPS = [f"192.168.10.{i}" for i in range(11, 21)]          # office users
NORMAL_EXTERNAL = ["203.0.113.10", "203.0.113.11", "198.51.100.23"]  # doc ranges

SCANNER_IPS = ["198.51.100.99"]        # planted port scanner
BRUTE_IPS = ["203.0.113.77"]           # planted brute forcer
SUSPICIOUS_IPS = ["198.51.100.200", "203.0.113.201"]  # rare-geo pattern


def generate(seed=42):
    """Return a list of labelled synthetic traffic records (dicts)."""
    rng = random.Random(seed)
    base = datetime(2026, 12, 20, 8, 0, 0)
    rows = []

    def add(ts, ip, port, proto, nbytes, packets, country, status, label):
        rows.append({
            "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": ip, "dst_port": port, "protocol": proto,
            "bytes": nbytes, "packets": packets, "country": country,
            "status": status, "label": label, "data_origin": "synthetic",
        })

    # --- Normal users: web / DNS / mail during working hours -------------
    for ip in NORMAL_IPS + NORMAL_EXTERNAL:
        country = rng.choice(NORMAL_COUNTRIES)
        for _ in range(rng.randint(60, 110)):
            ts = base + timedelta(minutes=rng.randint(0, 9 * 60),
                                  seconds=rng.randint(0, 59))
            port = rng.choice([80, 443, 443, 443, 53, 25])
            add(ts, ip, port, "TCP" if port != 53 else "UDP",
                rng.randint(800, 45000), rng.randint(5, 60), country,
                "success" if rng.random() > 0.03 else "failed", "normal")

    # --- Planted port scanner: many distinct ports, tiny payloads --------
    for ip in SCANNER_IPS:
        ts = base + timedelta(hours=2)
        for port in rng.sample(range(1, 10000), 180):
            ts += timedelta(seconds=rng.randint(1, 4))
            add(ts, ip, port, "TCP", rng.randint(40, 120), rng.randint(1, 2),
                "PK", "failed", "port_scanner")

    # --- Planted brute forcer: repeated failed SSH/RDP attempts ----------
    for ip in BRUTE_IPS:
        ts = base + timedelta(hours=4)
        for i in range(140):
            ts += timedelta(seconds=rng.randint(3, 12))
            add(ts, ip, rng.choice([22, 22, 22, 3389]), "TCP",
                rng.randint(200, 900), rng.randint(3, 8), "AE",
                "failed" if i < 138 else "success", "brute_forcer")

    # --- Planted suspicious pattern: fictional rare geo (XX/UNKNOWN),
    #     off-hours, high volume to admin ports. Country alone is NOT
    #     treated as proof of malice by the analyser; it is one signal. ---
    for ip, country in zip(SUSPICIOUS_IPS, ["XX", "UNKNOWN"]):
        ts = base.replace(hour=2, minute=15)  # 02:15, off-hours
        for _ in range(55):
            ts += timedelta(seconds=rng.randint(5, 40))
            add(ts, ip, rng.choice([22, 3389, 8080, 443]), "TCP",
                rng.randint(300, 3000), rng.randint(3, 20), country,
                "failed" if rng.random() > 0.25 else "success",
                "suspicious_country")

    rows.sort(key=lambda r: r["timestamp"])
    return rows


def write_csv(rows, path):
    fields = ["timestamp", "src_ip", "dst_port", "protocol", "bytes",
              "packets", "country", "status", "label", "data_origin"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    data = generate()
    write_csv(data, "output/traffic_log.csv")
    print(f"Wrote {len(data)} labelled synthetic records to output/traffic_log.csv")
