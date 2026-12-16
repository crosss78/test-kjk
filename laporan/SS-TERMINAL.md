# Daftar screenshot terminal (diambil manusia)

Semua perintah hanya MEMBACA (menampilkan ulang bukti atau status) dan aman diulang. Jalankan dari `~/fpk-uji` di VM-lab
kecuali disebut lain. Simpan sebagai PNG di `laporan/img/` dengan nama persis seperti di bawah.

### SS-01: Prasyarat — semua unit aktif dan tidak ada proses tertinggal
- Dipakai di: Bab 4, 4.2 T0
- Simpan sebagai: laporan/img/ss-01-t0-unit-namespace.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  sed -n '1,45p' uji/bukti/T0-prasyarat.txt
  ```
- Yang harus terlihat di layar: 16 baris `active`, timer `active`, output cek-namespace tanpa kata TERTINGGAL, jam 2026-12-16T18:48:21Z.

### SS-02: lab-test.sh 5 PASS
- Dipakai di: Bab 4, 4.2 T0
- Simpan sebagai: laporan/img/ss-02-t0-lab-test.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  sed -n '/lab-test.sh/,/selesai: 0 gagal/p' uji/bukti/T0-prasyarat.txt; grep -A1 'fw-mode' uji/bukti/T0-prasyarat.txt
  ```
- Yang harus terlihat di layar: PASS T1..T5, "selesai: 0 gagal", fw-mode `audit`.

### SS-03: T1 — harness jendela pasif 2 jam
- Dipakai di: Bab 4, 4.3 T1
- Simpan sebagai: laporan/img/ss-03-t1-harness.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  sed -n '1,40p' uji/bukti/T1-harness.md
  ```
- Yang harus terlihat di layar: matriks (POL-01/02 TN 1), 5 alert "tanpa tes penyebab" dengan waktu 17:44:35Z dan 18:48:2xZ, triage 0 kosong, validator LOLOS.

### SS-04: T1 — kelima alert berasal dari uji manual (conn.log)
- Dipakai di: Bab 4, 4.3 T1
- Simpan sebagai: laporan/img/ss-04-t1-asal-alert.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -E '"p":(5432|9000|9001|22),' uji/bukti/T1-fp-normal.txt
  ```
- Yang harus terlihat di layar: baris conn.log 17:44:35Z office->DB:5432 SF dan 18:48:23/25/26Z port 9000, 9001, 22 (S0).

### SS-05: T1 — lookalike TN karena allowlist (simulasi tanpa allowlist)
- Dipakai di: Bab 4, 4.3 T1
- Simpan sebagai: laporan/img/ss-05-t1-tanpa-allowlist.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cat uji/bukti/T1-sim-tanpa-allowlist.jsonl.deteksi.tsv; grep -A3 'allowlist:' policy/policy.yaml
  ```
- Yang harus terlihat di layar: POL-01 172.16.20.10 -> 203.0.113.80 18:30:02Z dan POL-02 dari 192.168.10.52 bila allowlist dikosongkan.

### SS-06: T1b — 2 FP POL-02 pada data jam kerja (offline)
- Dipakai di: Bab 4, 4.3 T1
- Simpan sebagai: laporan/img/ss-06-t1b-fp-pol02.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cat uji/bukti/T1b-sim-alerts.jsonl.deteksi.tsv; jq -c '{src_ip,dst_ip,m:.evidence.metrics|{connections,interval_mean_seconds,interval_cv}}' uji/bukti/T1b-sim-alerts.jsonl
  ```
- Yang harus terlihat di layar: dua alert 03:32:36Z dari 172.16.10.10, 10 koneksi, CV 0.177.

### SS-07: T2a — kartu beaconing
- Dipakai di: Bab 4, 4.4 T2
- Simpan sebagai: laporan/img/ss-07-t2a-beaconing.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cut -c1-260 uji/bukti/T2a-beaconing.txt
  ```
- Yang harus terlihat di layar: jam 02:41:45 WIB, 12/12 beacon http=200, alert POL-02 19:43:15Z (CV 0.00013) dan POL-06.

### SS-08: T2b — kartu DNS smuggling
- Dipakai di: Bab 4, 4.4 T2
- Simpan sebagai: laporan/img/ss-08-t2b-dns.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cut -c1-260 uji/bukti/T2b-dns-smuggling.txt
  ```
- Yang harus terlihat di layar: 120 query terjawab, alert POL-03 dari 192.168.10.51 dan 172.16.10.53, POL-06 evil.test.

### SS-09: T2c — night upload severity high di jam malam
- Dipakai di: Bab 4, 4.4 T2
- Simpan sebagai: laporan/img/ss-09-t2c-night-upload.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cut -c1-330 uji/bukti/T2c-night-upload.txt
  ```
- Yang harus terlihat di layar: 02:50:45 WIB, orig_bytes 83900584, POL-01 severity high, baseline_p95_bytes 0.0.

### SS-10: T2d — perangkat baru dicolok lalu dicabut otomatis
- Dipakai di: Bab 4, 4.4 T2
- Simpan sebagai: laporan/img/ss-10-t2d-new-device.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cut -c1-260 uji/bukti/T2d-new-device.txt
  ```
- Yang harus terlihat di layar: ip=192.168.10.100 mac=02:bb:dc:f7:8f:e6, "dicabut", tidak ada namespace dev-*, alert POL-04 medium.

### SS-11: T2e — tiga alur terlarang (mode audit)
- Dipakai di: Bab 4, 4.4 T2
- Simpan sebagai: laporan/img/ss-11-t2e-pol05.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cut -c1-260 uji/bukti/T2e-pol05-forbidden.txt
  ```
- Yang harus terlihat di layar: fw-mode audit, 3 kali TERSAMBUNG, 3 alert POL-05 high (SF).

### SS-12: T2 — harness sebelum dan sesudah perbaikan P3
- Dipakai di: Bab 4, 4.4 T2 dan Bab 5 (P3)
- Simpan sebagai: laporan/img/ss-12-t2-harness.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  sed -n '7,16p;/tanpa tes penyebab/,/## Triage/p' uji/bukti/T2-harness-awal.md; echo ======== SESUDAH; sed -n '7,16p;/Deteksi sekunder/,/## Aktivitas/p' uji/bukti/T2-harness.md
  ```
- Yang harus terlihat di layar: sebelum POL-06 FP 5; sesudah POL-06 TP 4, FP 0, tabel deteksi sekunder.

### SS-13: P2 — triage POL-05 sebelum/sesudah
- Dipakai di: Bab 5 (P2)
- Simpan sebagai: laporan/img/ss-13-p2-triage.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cat uji/bukti/P2-triage-conn-states.txt
  ```
- Yang harus terlihat di layar: "(-)" pada runner 546451c, "(SF)" pada clone fase4, 4 passed.

### SS-14: P4 — baseline POL-01 sebelum/sesudah (simulasi 3 hari)
- Dipakai di: Bab 5 (P4)
- Simpan sebagai: laporan/img/ss-14-p4-baseline.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -v '^{' uji/bukti/P4-pol01-baseline.txt | sed -n '/for f in/,$p'
  ```
- Yang harus terlihat di layar: kolom baseline_p95_bytes 0.0 (sebelum) vs ~5040 (sesudah), "IDENTIK", 8 passed.

### SS-15: T3 — beacon lambat 60 dtk: 12 koneksi tercatat, tidak ada POL-02 live
- Dipakai di: Bab 4, 4.5 T3
- Simpan sebagai: laporan/img/ss-15-t3-live.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -E 'beacon|koneksi berhasil' uji/bukti/T3-beacon-lambat.txt | tail -4; cat uji/bukti/T3-poller.txt; sed -n '7,16p' uji/bukti/T3-harness.md
  ```
- Yang harus terlihat di layar: 12/12 beacon, poller hanya POL-06 (latensi 25–28 dtk), harness POL-02 FN 1.

### SS-16: T3 — simulasi offline: lookback 300 vs lookback dari policy (900)
- Dipakai di: Bab 4, 4.5 T3 dan Bab 5 (P5)
- Simpan sebagai: laporan/img/ss-16-t3-offline.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  for f in T3-sim-546451c-lookback300 T3-sim-fase4-lookback-policy; do echo "== $f"; cat uji/bukti/$f.jsonl.deteksi.tsv; done
  ```
- Yang harus terlihat di layar: kiri hanya POL-06; kanan POL-02 192.168.10.51 -> 203.0.113.66 pada 20:19:07Z.

### SS-17: P5/P6 — CV interval POL-02: FP sah vs beacon serangan
- Dipakai di: Bab 5 (P5, P6)
- Simpan sebagai: laporan/img/ss-17-p6-cv.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -v '^###\|rc=\|baris Zeek\|alert ->' uji/bukti/P5-cv-evaluasi.txt | sed -n '/P5-sim3d-lookback900/,/cv0.15/p'
  ```
- Yang harus terlihat di layar: kolom terakhir (CV) 0.188–0.1997 untuk resolver:53 dan ≤ 0.00012 untuk 203.0.113.66.

### SS-18: P6 — hasil gabungan lookback 900 + CV 0.15
- Dipakai di: Bab 5 (P6)
- Simpan sebagai: laporan/img/ss-18-p6-gabungan.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  sed -n '/uniq -c/,$p' uji/bukti/P6-gabungan.txt
  ```
- Yang harus terlihat di layar: jumlah alert per policy sebelum/sesudah (POL-02 10 -> 7) dan T1b gabungan 0 alert.

### SS-19: T4 — Suricata dimatikan: alert POL-07 dan triage
- Dipakai di: Bab 4, 4.6 T4
- Simpan sebagai: laporan/img/ss-19-t4-suricata.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -v '^{"id": "a-20261216-c40cf10b"' uji/bukti/T4-s1-suricata.txt | cut -c1-260
  ```
- Yang harus terlihat di layar: stop 20:24:48Z, alert critical suricata-sensor service_down 20:25:06Z, triage TP/P1, pemulihan active + ok: true + 0 TERTINGGAL.

### SS-20: T4 — Zeek dimatikan: pcap ring tetap merekam, alert POL-07
- Dipakai di: Bab 4, 4.6 T4
- Simpan sebagai: laporan/img/ss-20-t4-zeek.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -vE '"suricata-sensor tidak aktif|^\[rc|^$' uji/bukti/T4-s2-zeek.txt | cut -c1-200
  ```
- Yang harus terlihat di layar: Zeek inactive 20:26:30Z, pcap-ring active, paket office->web 20:26:30.168, alert zeek-sensor 20:27:25Z TP/P1, Zeek aktif lagi di namespace sensor.

### SS-21: T4 — latensi alert sampai nfw-alert (poller)
- Dipakai di: Bab 4, 4.5 T3 dan 4.6 T4
- Simpan sebagai: laporan/img/ss-21-poller.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cat uji/bukti/T3-poller.txt
  ```
- Yang harus terlihat di layar: 4 alert dengan latensi_dtk 25, 28, 30, 11.

### SS-22: T5 — blok_alur dengan alert POL-05 asli
- Dipakai di: Bab 4, 4.7 T5
- Simpan sebagai: laporan/img/ss-22-t5-blok-alur.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -v '^$' uji/bukti/T5-blok_alur.txt | cut -c1-200
  ```
- Yang harus terlihat di layar: TERSAMBUNG, usul, proposed, setujui sabil 10m, uji PASS +4, GAGAL, dicabut, TERSAMBUNG, rolled_back.

### SS-23: T5 — blok_ip, sinkhole, karantina (ringkas)
- Dipakai di: Bab 4, 4.7 T5
- Simpan sebagai: laporan/img/ss-23-t5-lainnya.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  for j in blok_ip sinkhole karantina; do echo "== $j"; grep -E 'http=|status:|packets transmitted|^PASS|^FAIL|terpasang|dicabut' uji/bukti/T5-$j.txt | cut -c1-150; done
  ```
- Yang harus terlihat di layar: untuk tiap jenis: berhasil -> PASS -> gagal/NXDOMAIN/0 received -> dicabut -> berhasil lagi.

### SS-24: T5 — jejak Zeek (SF/S0/SF, NXDOMAIN) dan Loki nfw-respon
- Dipakai di: Bab 4, 4.7 T5
- Simpan sebagai: laporan/img/ss-24-t5-jejak.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -v '^###\|^\[rc' uji/bukti/T5-jejak-zeek.txt; grep -v '^###\|^\[rc' uji/bukti/T5-jejak-loki-daftar.txt | tail -12
  ```
- Yang harus terlihat di layar: SF, S0, S0, SF untuk 5432 dan 80; NOERROR/NXDOMAIN/NOERROR; daftar akhir semua rolled_back.

---

## Uji ulang fase 4b (R0–R5)

### SS-28: R0 — origin/dev ce37e73 dan prasyarat uji ulang
- Dipakai di: Bab 4, 4.11 (keadaan)
- Simpan sebagai: laporan/img/ss-28-r0-prasyarat.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  git -C ~/fpk-uji log --oneline 546451c..origin/dev; grep -vE '^\s*$' uji/bukti/R0-prasyarat.txt | sed -n '/diff --stat/,$p' | cut -c1-150
  ```
- Yang harus terlihat di layar: 5 commit P1–P6 (518aa27..ce37e73), diff kode kosong, unit sensor `active running`, `audit`, tanpa dev-*, semua `rolled_back`, Loki http=200.

### SS-29: R1 — lima kartu ulang: harness 7/7 TP
- Dipakai di: Bab 4, 4.11 R1
- Simpan sebagai: laporan/img/ss-29-r1-harness.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  jq -r '[.ts,.policy_id,.src_ip,(.dst_ip//"-"),.severity,.triage.decision,.triage.priority] | @tsv' uji/bukti/R1-alerts.jsonl; sed -n '/## Matriks/,/## Deteksi sekunder/p' uji/bukti/R1-harness.md
  ```
- Yang harus terlihat di layar: 13 alert 21:40:30Z–21:56:16Z, matriks POL-01..05 TP tanpa FN/FP, 7 baris tes **TP**, POL-06 4 TP.

### SS-30: R1/R2 — latensi pipeline (poller Loki)
- Dipakai di: Bab 4, 4.11 R1 dan R2
- Simpan sebagai: laporan/img/ss-30-r-poller.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  cut -f1-6,8 uji/bukti/R-poller.txt
  ```
- Yang harus terlihat di layar: setiap alert R1/R2 dengan jam terlihat, `ts`, dan latensi_dtk (alert utama 17–37 dtk).

### SS-31: R1b — POL-03 lahir dari 1 query (batas bucket 5 menit)
- Dipakai di: Bab 4, 4.11 R1 (analisis), Bab 6
- Simpan sebagai: laporan/img/ss-31-r1b-bucket.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -E '"POL-03"|bucket5m|# query' uji/bukti/R1b-dns-smuggling.txt | cut -c1-230
  ```
- Yang harus terlihat di layar: alert POL-03 `query_count` 1 dan 2 ber-`ts` 21:44:59Z; query pertama di bucket 21:40:00Z, query berikutnya di bucket 21:45:00Z.

### SS-32: R2 — beacon lambat 60 dtk kini terdeteksi POL-02
- Dipakai di: Bab 4, 4.11 R2
- Simpan sebagai: laporan/img/ss-32-r2-beacon-lambat.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -E 'beacon (1|10|12)/12|selesai' uji/bukti/R2-beacon-lambat.txt; jq -c '{ts,policy_id,src_ip,dst_ip,m:.evidence.metrics}' uji/bukti/R2-alerts.jsonl | cut -c1-260; sed -n '/## Tes skenario/,/## Deteksi sekunder/p' uji/bukti/R2-harness.md
  ```
- Yang harus terlihat di layar: beacon 22:06:34–22:17:34Z, alert POL-02 `ts` 22:15:34Z (10 koneksi, CV 0,00001), harness **TP** (di T3: FN).

### SS-33: R3 — isi alert setelah perbaikan (P2, P4, alert dobel)
- Dipakai di: Bab 4, 4.11 R3
- Simpan sebagai: laporan/img/ss-33-r3-isi-alert.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -vE '^\s*$|^\[rc' uji/bukti/R3-isi-alert.txt | cut -c1-200
  ```
- Yang harus terlihat di layar: host_log POL-05 "(-)" di T2 vs "(SF)" di R1; metrik POL-01 `baseline_p95_bytes` 0.0 dan `baseline_windows` 1008; hasil cek dobel (a) 0, (b) 0.

### SS-34: R3 — riwayat baseline POL-01 sejak runner dipasang ulang
- Dipakai di: Bab 4, 4.11 R3
- Simpan sebagai: laporan/img/ss-34-r3-baseline.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -vE '^\s*$|^\[rc|^###' uji/bukti/R3-pol01-baseline.txt
  ```
- Yang harus terlihat di layar: 192.168.10.52 dengan 4 bucket terisi (termasuk 83.899.034 byte), p95 atas 1008 bucket = 0.0, butuh 51 bucket (~8,5 jam) agar p95 > 0.

### SS-35: R4/R5 — alert palsu sejak pemasangan dan pemulihan akhir
- Dipakai di: Bab 4, 4.11 R4 dan R5
- Simpan sebagai: laporan/img/ss-35-r4-r5.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -vE '^\s*$|^\[rc' uji/bukti/R4-fp.txt | cut -c1-200; grep -vE '^\s*$|^\[rc' uji/bukti/R5-pemulihan.txt | cut -c1-150
  ```
- Yang harus terlihat di layar: daftar alert sejak 21:30Z dengan asal masing-masing, kandidat FP; tanpa dev-*, tanpa `applied`, `audit`, 0 TERTINGGAL.

## Screenshot Grafana (diambil sesi Claude Code terpisah di VM-mgmt)

Dashboard: "Network Flow Watch - SOC Dashboard" (uid `nfw-main-overview`, file `dashboard/dashboards/nfw-overview.json`). Zona waktu panel: pakai UTC (Dashboard settings → Time zone: UTC)
supaya cocok dengan bukti. Rentang waktu ditulis dalam UTC (WIB = UTC+7).

| ID | Judul | Panel | Rentang waktu (UTC) | Yang harus terlihat | Simpan sebagai |
|---|---|---|---|---|---|
| GRAFANA-01 | Ringkasan dashboard saat kartu T2 | seluruh dashboard (panel 1–4, 7) | 2026-12-16 19:40:00 – 20:10:00 | Total Alert Final 13, Alert Cocok TI > 0, Alert Tanpa Triage 0 | laporan/img/grafana-01-ringkasan-t2.png |
| GRAFANA-02 | Alert Tanpa Triage tetap 0 sepanjang fase 4 | panel 4 "Alert Tanpa Triage (Wajib 0)" | 2026-12-16 17:40:00 – 21:00:00 | nilai 0 | laporan/img/grafana-02-tanpa-triage.png |
| GRAFANA-03 | Tabel alert + TI + triage | panel 7 "Alerts + Threat Intel + Triage Note + Status Perbaikan Firewall" | 2026-12-16 19:40:00 – 20:10:00 | baris POL-01..POL-06 dari T2, kolom triage terisi | laporan/img/grafana-03-tabel-alert.png |
| GRAFANA-04 | Detail 4 langkah triage alert night upload | panel 8 "Detail Log Alert & 4 Langkah Triage", baris a-20261216-19cbd14a | 2026-12-16 19:50:00 – 19:52:00 | severity high, triage alert/sessions/host_log/decision/priority/recommended_action | laporan/img/grafana-04-triage-pol01.png |
| GRAFANA-05 | Celah log Zeek saat T4 skenario 2 | panel 9 "Kesehatan Sensor: Laju Log Zeek Masuk ke Loki (POL-07)" | 2026-12-16 20:15:00 – 20:40:00 | laju turun ke 0 sekitar 20:26:30–20:28:00, lalu pulih | laporan/img/grafana-05-celah-zeek.png |
| GRAFANA-06 | Jejak lingkaran perbaikan T5 | panel 12 "Jejak Lingkaran Perbaikan Firewall (nfw-respon)" | 2026-12-16 20:31:00 – 20:34:00 | 20 baris: diusulkan, disetujui, dipasang, uji_ulang, dicabut untuk 4 alert | laporan/img/grafana-06-jejak-respon.png |
| GRAFANA-07 | Siapa bicara dengan siapa selama kartu | panel 5 "Who Talks to Whom" | 2026-12-16 19:40:00 – 20:00:00 | pasangan 192.168.10.5x -> 203.0.113.66 dan -> 172.16.10.53 | laporan/img/grafana-07-who-talks.png |
| GRAFANA-08 | Dashboard saat uji ulang R1–R2 (runner ce37e73) | seluruh dashboard (panel 1–4, 7) | 2026-12-16 21:38:00 – 22:30:00 | Total Alert Final 16, Alert Tanpa Triage 0, baris POL-01..06 dari R1 dan POL-02 office2 22:15:34Z | laporan/img/grafana-08-uji-ulang.png |

### SS-25: T6 — mode enforce: lab-test, generator, alur terlarang diblok, counter nft
- Dipakai di: Bab 4, 4.8 T6
- Simpan sebagai: laporan/img/ss-25-t6-enforce.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -E '^###|^enforce|^audit|mode=|^PASS|^selesai|"rc":|diblok|drop comment|^rc:' uji/bukti/T6-enforce.txt | cut -c1-170
  ```
- Yang harus terlihat di layar: mode=enforce, lab-test 5 PASS, selftest rc 0, 3 alur "diblok/gagal", counter drop 9 paket, rc: 32 0, kembali mode=audit.

### SS-26: T6 — harness: 3 alert POL-05 medium (S0, diblok)
- Dipakai di: Bab 4, 4.8 T6
- Simpan sebagai: laporan/img/ss-26-t6-harness.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  sed -n '7,30p' uji/bukti/T6-harness.md; grep -E 'a-20261216-(44c910fe|2755ffc6|22c63aa3)' uji/bukti/T6-enforce.txt | cut -c1-200
  ```
- Yang harus terlihat di layar: POL-05 TP 3, severity medium, conn_states ["S0"], blocked 1.

### SS-27: T7 — pemulihan akhir dan kebersihan
- Dipakai di: Bab 4, 4.9 T7
- Simpan sebagai: laporan/img/ss-27-t7-pemulihan.png
- Jalankan di: VM-lab
- Perintah (salin persis):
  ```bash
  grep -vE '^\[rc|^\s*$' uji/bukti/T7-pemulihan.txt | grep -vE '^\s*(type|flags|\}|table|set|chain|elements|ip saddr|ip daddr|ether|meta|--)' | cut -c1-150
  ```
- Yang harus terlihat di layar: 9 active, ok true, 0 TERTINGGAL, 0 dev-*, 9 rolled_back, set respon tanpa elements, audit, lab-test 5 PASS.
