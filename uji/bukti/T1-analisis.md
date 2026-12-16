# T1 analisis (ditulis Claude Code; data mentah di T1-fp-normal.txt, T1-harness.md, T1b-offline-siang.txt)

Jendela live: 2026-12-16 17:40:00Z – 19:40:00Z (00:40–02:40 WIB, 17 Des), runner commit 546451c.

## Alert engine di jendela: 5, semuanya dari uji manual (bukan trafik normal)
| Alert | ts | Policy | Alur | Penyebab (bukti) |
|---|---|---|---|---|
| a-20261216-d3ff515e | 17:44:35Z | POL-05 high | 192.168.10.50 -> 172.16.20.10:5432 SF | uji manual POL-05 Sabil (CLAUDE.md), conn.log 17:44:35Z |
| a-20261216-023b4d2d | 18:48:23Z | POL-05 high | 192.168.10.50 -> 172.16.10.10:9000 SF | lab-test.sh T1 (T0 18:48:21Z), conn.log 18:48:23Z |
| a-20261216-71f747af | 18:48:25Z | POL-06 high | 172.16.20.10 -> 203.0.113.66:9001 | lab-test.sh T2 ke IP penyerang lab (feed lab-local) |
| a-20261216-1f8b1954 | 18:48:25Z | POL-05 high | 172.16.20.10 -> 203.0.113.66:9001 SF | lab-test.sh T2 |
| a-20261216-50401e68 | 18:48:26Z | POL-05 medium | 172.16.10.10 -> 192.168.10.50:22 S0 | lab-test.sh T3 (diblok tabel labtest -> S0 -> medium, sesuai desain) |

Harness menghitungnya "FP tanpa tes penyebab" karena kedua uji manual tidak menulis run log (runs.jsonl).
Setelah dicocokkan manual dengan conn.log: **FP dari trafik normal = 0** (semua POL), termasuk **POL-04 = 0 dan POL-05 = 0**.

## Lookalike generator
| Lookalike | Kejadian | Hasil live | Tanpa allowlist (simulasi offline, T1-sim-tanpa-allowlist.jsonl) |
|---|---|---|---|
| POL-01 backup data -> backup.test 80 137 518 byte, 18:30:02Z | 1 | TN | POL-01 high 18:30:02Z |
| POL-02 health check office3 -> web tiap 30 dtk | 240 | TN | POL-02 setiap ~10 menit (cooldown) ke web dan resolver |
TN di jendela ini adalah hasil allowlist policy.yaml (beralasan, milik Aura/Azza), bukan karena detektor buta.

## Keterbatasan jendela live
- Seluruh jendela di luar jam kerja WIB (07–18): generator dalam mode jarang, lookalike POL-03 (nama CDN panjang) tidak berjalan,
  web_to_db jeda 120–300 dtk. Karena itu ditambah T1b: simulasi runner offline pada data jam kerja 16 Des 00:00–09:30Z
  (07:00–16:30 WIB), jendela yang bersih dari tes kartu (run log: tes pertama 09:30:47Z).
- T1b (T1b-offline-siang.txt): 2 alert POL-02 pada 03:32:36Z, dmz 172.16.10.10 -> 172.16.10.53:53/udp dan -> 172.16.20.10:5432/tcp,
  10 koneksi, CV 0.177 (< 0.2). Sumber: web_to_db generator (jeda acak 10–60 dtk; DNS "db" + psql). Ini FP sungguhan:
  sampel 10 interval acak kebetulan teratur. Berkaitan dengan lookback 5 menit (hanya ~10 koneksi terlihat); lihat T3.
  Lookalike POL-03 (cdn_long_name, label 32 hex) di T1b: 0 alert POL-03.
