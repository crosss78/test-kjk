#!/usr/bin/env python3
"""Simulasi runner (detect/runner.py) secara offline dari log Zeek di disk. Alat uji fase 4.

Runner asli: tiap POLL detik membaca {job="zeek"} dari Loki selama LOOKBACK terakhir (menurut WAKTU MASUK
Loki, bukan ts Zeek), lalu engine.process(records, now) -> TI + triage -> Loki.
Simulasi ini meniru itu dengan FileSource:
  - waktu masuk Loki sebuah baris ~= ts + duration (conn.log ditulis saat koneksi selesai) + --delay;
  - setiap langkah `now` (start..end, kelipatan --step) engine diberi baris dengan waktu masuk di (now-lookback, now];
  - --lookback bisa satu nilai untuk semua detektor (perilaku runner sekarang, default 300 dtk),
    atau "per-detector" = tiap detektor diberi jendela sepanjang jendela policy-nya (usulan perbaikan T3).
State cooldown / POL-04 disimpan di direktori sementara (tidak menyentuh detect/state).
POL-07 tidak disimulasikan (sumbernya job=nfw-health, bukan log Zeek).

Contoh:
  python uji/tools/sim_runner.py --logs /var/log/zeek/archive/conn.2026-12-16-19-00-00.log /var/log/zeek/current \
      --start 2026-12-16T19:40:00Z --end 2026-12-16T20:30:00Z --out sim.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from detect.config import Config  # noqa: E402
from detect.flood import FloodFilter  # noqa: E402
from detect.sources import FileSource  # noqa: E402
from detect.detectors.night_upload import NightUploadDetector  # noqa: E402
from detect.detectors.beaconing import BeaconingDetector  # noqa: E402
from detect.detectors.dns_smuggling import DNSSmugglingDetector  # noqa: E402
from detect.detectors.new_device import NewDeviceDetector  # noqa: E402
from detect.detectors.zone_matrix import ZoneMatrixDetector  # noqa: E402
from intel.detector import ThreatIntelDetector  # noqa: E402
from intel.feed import FeedStore  # noqa: E402
from intel.lookup import ZoneDirectory  # noqa: E402
from triage.generator import enrich_and_triage  # noqa: E402

LOGS = ("conn", "dns", "ssl")


def iso(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def masuk(rec: dict, delay: float) -> float:
    """Perkiraan waktu baris masuk Loki."""
    d = rec.get("duration")
    try:
        d = float(d) if d is not None else 0.0
    except (TypeError, ValueError):
        d = 0.0
    return float(rec["ts"]) + d + delay


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--logs", nargs="+", required=True, help="file .log/.log.gz Zeek atau direktori")
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--step", type=int, default=30, help="interval polling runner (dtk)")
    ap.add_argument("--lookback", default="300", help="detik, atau 'per-detector'")
    ap.add_argument("--delay", type=float, default=2.0, help="jeda tulis Zeek + Alloy + Loki (dtk)")
    ap.add_argument("--policy", help="policy.yaml alternatif")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    cfg = Config(policy_path=Path(a.policy)) if a.policy else Config()
    tmp = Path(tempfile.mkdtemp(prefix="sim-runner-"))
    feed = FeedStore()
    snap = feed.load(now=iso(a.start))
    zones = ZoneDirectory()
    dets = [
        NightUploadDetector(cfg),
        BeaconingDetector(cfg),
        DNSSmugglingDetector(cfg),
        NewDeviceDetector(cfg, state_path=tmp / "pol04.json"),
        ZoneMatrixDetector(cfg),
        ThreatIntelDetector(snapshot=snap, zones=zones),
    ]
    flood = FloodFilter.from_config(cfg, state_path=tmp / "cooldown.json")

    jendela = {}
    for d in dets:
        if a.lookback == "per-detector":
            p = cfg.policy["policies"][d.policy_id].get("params", {})
            w = cfg.seconds(d.policy_id, "window") if "window" in p else 300
            jendela[d.name] = max(300, w)
        else:
            jendela[d.name] = int(a.lookback)
    terpanjang = max(jendela.values())

    files = [p for p in FileSource(*a.logs)._daftar_file() if p.name.split(".")[0] in LOGS]
    recs = FileSource(*files).read()
    for r in recs:
        r["_masuk"] = masuk(r, a.delay)
    recs.sort(key=lambda r: r["_masuk"])
    print(f"{len(recs)} baris Zeek dari {len(files)} file; lookback {jendela}", file=sys.stderr)

    start, end = iso(a.start), iso(a.end)
    now = start
    hasil = []
    lo = hi = 0
    while now <= end:
        t = now.timestamp()
        while lo < len(recs) and recs[lo]["_masuk"] <= t - terpanjang:
            lo += 1
        while hi < len(recs) and recs[hi]["_masuk"] <= t:
            hi += 1
        jendela_rec = recs[lo:max(lo, hi)]
        alerts = []
        for d in dets:
            batas = t - jendela[d.name]
            sub = [r for r in jendela_rec if r["_masuk"] > batas]
            sub.sort(key=lambda r: float(r["ts"]))
            alerts += d.process(sub, now)
        alerts = [x for x in alerts if not cfg.is_allowlisted(x, now)]
        alerts = flood.filter(alerts)
        for x in alerts:
            x = enrich_and_triage(x, snapshot=snap, zones=zones, zeek_records=jendela_rec, now=now)
            x["_sim_now"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            hasil.append(x)
        now += timedelta(seconds=a.step)

    with open(a.out, "w", encoding="utf-8") as f:
        for x in sorted(hasil, key=lambda x: x["ts"]):
            f.write(json.dumps({k: v for k, v in x.items() if k != "_sim_now"}) + "\n")
    with open(a.out + ".deteksi.tsv", "w", encoding="utf-8") as f:
        f.write("ts_alert\tdilaporkan_pada\tpolicy\tsrc\tdst\tseverity\n")
        for x in sorted(hasil, key=lambda x: x["ts"]):
            f.write(f"{x['ts']}\t{x['_sim_now']}\t{x['policy_id']}\t{x['src_ip']}\t{x['dst_ip']}\t{x['severity']}\n")
    print(f"{len(hasil)} alert -> {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
