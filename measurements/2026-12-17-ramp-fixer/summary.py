"""Offline summaries of the paired v6 TCP measurements. Python 3.9+."""
import csv
from statistics import median
from collections import Counter
from pathlib import Path

with Path(__file__).with_name("results.csv").open(encoding="utf-8", newline="") as f:
    rows = list(csv.DictReader(f))

def complete(r):
    return (r["code"] == "206" and r["rc"] == "0" and r["mime"] == "video/mp4"
            and int(r["bytes"]) == 2097152 and r["remote_ip"] == r["ip"])

def speed(r):
    return int(r["bytes"]) * 8e-6 / float(r["total"])

def report(group):
    for mode in ("ramp", "fixer"):
        trials = [r for r in group if r["mode"] == mode]
        successes = [r for r in trials if complete(r)]
        first = [float(r["first"]) for r in trials if r["code"] == "206"]
        total = sum(float(r["total"]) for r in trials)
        effective = sum(int(r["bytes"]) for r in trials) * 8e-6 / total
        print(mode, len(successes), "/", len(trials),
              "median Mbps", round(median(map(speed, successes)), 2) if successes else "-",
              "TTFB ms", round(1000 * median(first)) if first else "-",
              "aggregate Mbps", round(effective, 2),
              "failures", dict(Counter((r["code"],r["rc"]) for r in trials if not complete(r))))
    pairs = {(r["ip"],r["round"],r["mode"]): r for r in group}
    ratios = []
    for (ip, n, mode), a in pairs.items():
        if mode != "ramp": continue
        b = pairs[ip,n,"fixer"]
        if complete(a) and complete(b):
            ratios.append(speed(b) / speed(a))
    if ratios:
        print("fixer faster", sum(r > 1 for r in ratios), "/", len(ratios),
              "median paired change", round(100*(median(ratios)-1), 2), "%")

measured = [r for r in rows if r["batch"] in ("fresh","second")]
assert len(measured) == 32
assert all(r["httpver"] == "1.1" and int(r["queued"]) > 0 and int(r["scale1"]) >= 1
           and int(r["win1"]) > 0 and int(r["restored"]) > 0 for r in measured)
for ip in sorted({r["ip"] for r in measured}):
    group = [r for r in measured if r["ip"] == ip]
    assert Counter((int(r["round"]),r["mode"]) for r in group) == Counter(
        (n,m) for n in range(1,9) for m in ("ramp","fixer"))
    print(ip)
    report(group)
print("Combined")
report(measured)
