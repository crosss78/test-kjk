"""R3/P4: tiru riwayat POL-01 runner sejak restart 21:30Z (lookback 900, polling 30 dtk) dari log Zeek di disk."""
import sys, json
from datetime import timedelta
from pathlib import Path
sys.path.insert(0, str(Path.home() / "fpk-uji"))
sys.path.insert(0, str(Path.home() / "fpk-uji/uji/tools"))
from sim_runner import iso, masuk  # noqa
from detect.config import Config
from detect.sources import FileSource
from detect.detectors.night_upload import NightUploadDetector

start, end = iso(sys.argv[1]), iso(sys.argv[2])
cfg = Config(); det = NightUploadDetector(cfg)
recs = [r for r in FileSource("/var/log/zeek/current/conn.log").read()]
for r in recs: r["_masuk"] = masuk(r, 2.0)
now = start; alerts = []
while now <= end:
    t = now.timestamp()
    sub = sorted([r for r in recs if t - 900 < r["_masuk"] <= t], key=lambda r: float(r["ts"]))
    alerts += det.process(sub, now)
    now += timedelta(seconds=30)
for ip, isi in sorted(det.riwayat.items()):
    nz = sorted((b, n) for b, n in isi.items() if n > 0)
    baseline = [isi.get(b, 0) for b in range(max(isi) - 1008, max(isi))]
    print(f"{ip:15s} bucket_terisi={len(nz):2d} byte/bucket={[n for _, n in nz]} p95_atas_1008={det._p95(baseline):.1f}")
print("bucket minimal agar p95 > 0: lebih dari 5% x 1008 =", int(0.05 * 1007) + 1, "bucket = ~", round((int(0.05 * 1007) + 1) * 10 / 60, 1), "jam aktivitas")
from collections import Counter
c = Counter((a["ts"], a["policy_id"], a["src_ip"], a["dst_ip"], a["evidence"]["metrics"]["baseline_p95_bytes"], a["evidence"]["metrics"]["baseline_windows"]) for a in alerts)
print("alert detektor sebelum cooldown (kejadian, jumlah polling yang memunculkannya; cooldown per ts kejadian menekan ulangan):")
for k, n in c.items():
    print("  ", *k, "dimunculkan di", n, "polling")
if False:
    print("alert", a["ts"], a["policy_id"], a["src_ip"], a["dst_ip"], json.dumps(a["evidence"]["metrics"]))
