#!/usr/bin/env python3
"""R4 fase 4b: seberapa dekat setiap kelompok koneksi dengan ambang POL-02.

Meniru syarat BeaconingDetector (detect/detectors/beaconing.py) untuk setiap koneksi sebagai "koneksi terbaru":
jendela (ts - window, ts], >= min_connections koneksi, semua interval di [min_interval, max_interval], lalu CV = pstdev/mean.
Mencetak per (src, dst, port, proto): jumlah koneksi, jumlah jendela yang memenuhi syarat jumlah, CV terkecil, dan
apakah lolos ambang CV policy (= akan menjadi alert bila tidak di-allowlist). Tidak memakai cooldown / allowlist.
Pakai: python uji/tools/r4_cv_scan.py --start ISO --end ISO <conn.log ...>
"""
import argparse
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean, pstdev

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from detect.config import Config  # noqa: E402
from detect.sources import FileSource  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--start", required=True)
ap.add_argument("--end", required=True)
ap.add_argument("logs", nargs="+")
a = ap.parse_args()
t0 = datetime.fromisoformat(a.start.replace("Z", "+00:00")).timestamp()
t1 = datetime.fromisoformat(a.end.replace("Z", "+00:00")).timestamp()

cfg = Config()
win = cfg.seconds("POL-02", "window")
p = cfg.params("POL-02")
n_min = int(p["min_connections"])
cv_max = float(p["max_interval_cv"])
i_min = cfg.seconds("POL-02", "min_interval")
i_max = cfg.seconds("POL-02", "max_interval")
print(f"policy POL-02: window={win}s min_connections={n_min} max_interval_cv={cv_max} interval=[{i_min},{i_max}]s")

grup = defaultdict(list)
for r in FileSource(*a.logs).read():
    try:
        ts = float(r["ts"])
    except (KeyError, TypeError, ValueError):
        continue
    if not (t0 <= ts <= t1) or "id.resp_p" not in r:
        continue
    grup[(r["id.orig_h"], r["id.resp_h"], r["id.resp_p"], r.get("proto"))].append(ts)

print("src\tdst\tport\tproto\tkoneksi\tjendela>=N\tjendela_lolos_interval\tCV_terkecil\tlolos_ambang")
for k, tss in sorted(grup.items(), key=lambda kv: -len(kv[1])):
    tss.sort()
    if len(tss) < n_min:
        continue
    n_jendela = n_interval = 0
    cv_min = None
    for latest in tss:
        w = [t for t in tss if latest - win < t <= latest]
        if len(w) < n_min:
            continue
        n_jendela += 1
        iv = [b - a_ for a_, b in zip(w, w[1:])]
        if any(x < i_min or x > i_max for x in iv):
            continue
        n_interval += 1
        cv = pstdev(iv) / mean(iv)
        cv_min = cv if cv_min is None else min(cv_min, cv)
    cvs = "-" if cv_min is None else f"{cv_min:.4f}"
    lolos = "-" if cv_min is None else ("YA" if cv_min <= cv_max else "tidak")
    print("\t".join(map(str, [*k, len(tss), n_jendela, n_interval, cvs, lolos])))
