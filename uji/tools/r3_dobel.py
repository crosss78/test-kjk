#!/usr/bin/env python3
"""R3 fase 4b: cari alert dobel untuk kejadian yang sama di ekspor alert engine (JSONL).

Lookback runner 900 dtk berarti setiap kejadian terbaca di ~30 polling berturut-turut. Alert dianggap dobel bila:
  (a) dua alert dengan policy + src + dst + ts sama, atau
  (b) dua alert dengan policy sama berbagi uid Zeek di evidence (kejadian yang sama dilaporkan ulang).
Juga mencetak setiap kunci (policy, src, dst) yang muncul > 1 kali beserta jaraknya, untuk diperiksa manual.
Pakai: python uji/tools/r3_dobel.py <alerts.jsonl>
"""
import json
import sys
from collections import defaultdict
from datetime import datetime


def t(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


alerts = [json.loads(x) for x in open(sys.argv[1], encoding="utf-8") if x.strip()]
print(f"{len(alerts)} alert dibaca")

sama = defaultdict(list)
kunci = defaultdict(list)
for a in alerts:
    sama[(a["policy_id"], a["src_ip"], a.get("dst_ip"), a["ts"])].append(a["id"])
    kunci[(a["policy_id"], a["src_ip"], a.get("dst_ip"))].append(a)

dobel_a = {k: v for k, v in sama.items() if len(v) > 1}
print(f"(a) policy+src+dst+ts sama: {len(dobel_a)}")
for k, v in dobel_a.items():
    print("   ", k, v)

dobel_b = []
per_pol = defaultdict(list)
for a in alerts:
    per_pol[a["policy_id"]].append(a)
for pol, isi in per_pol.items():
    for i in range(len(isi)):
        for j in range(i + 1, len(isi)):
            u1 = set(isi[i].get("evidence", {}).get("zeek_uids") or [])
            u2 = set(isi[j].get("evidence", {}).get("zeek_uids") or [])
            if u1 & u2:
                dobel_b.append((pol, isi[i]["id"], isi[j]["id"], sorted(u1 & u2)[:3]))
print(f"(b) policy sama berbagi uid Zeek: {len(dobel_b)}")
for x in dobel_b:
    print("   ", x)

print("kunci (policy, src, dst) yang muncul > 1 kali:")
for k, isi in kunci.items():
    if len(isi) > 1:
        isi.sort(key=lambda a: a["ts"])
        jarak = [int((t(b["ts"]) - t(a["ts"])).total_seconds()) for a, b in zip(isi, isi[1:])]
        print("   ", k, [a["ts"] for a in isi], "jarak dtk:", jarak)
