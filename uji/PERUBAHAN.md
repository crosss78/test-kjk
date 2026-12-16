# PERUBAHAN fase 4

Setiap perubahan kode saat pengujian. Format: gejala -> penyebab -> perubahan (file, commit) -> pemilik kode -> bukti uji ulang -> status pemasangan.
Semua perubahan: diperbaiki saat pengujian (Claude Code), **perlu persetujuan pemilik**. Belum ada yang di-push.

## P1. harness: opsi `--until` untuk uji pasif (T1)
- Gejala: `tests/harness.py --since 2026-12-16T17:40:00Z` keluar dengan "tidak ada tes di run log" karena tidak ada kartu
  sejak 17:40Z; dan bila ada tes, akhir jendela lookalike = akhir tes terakhir + 900 dtk, jadi jendela pasif 2 jam tidak bisa dinilai.
- Penyebab: harness dirancang hanya untuk jendela di sekitar tes kartu.
- Perubahan: `tests/harness.py` menerima `--until`; dengan `--since` + `--until` harness jalan walau tanpa tes, dan akhir
  jendela = `--until`. Tanpa `--until` perilaku lama tidak berubah. Logika TP/FP/FN/TN tidak diubah.
- Pemilik: Azza (harness). Commit: lihat `git log -- tests/harness.py` di branch fase4.
- Bukti: uji/bukti/T1-harness.md (dipakai di T1). pytest tetap lolos.
- Status: hanya di clone (alat uji di VM-lab, tidak perlu dipasang ke layanan).

## P2. triage: host_log POL-05 selalu "conn_state (-)"
- Gejala: semua alert POL-05 asli (mis. a-20261216-1caba44a, T2e) berisi triage.host_log "Cek conn_state firewall (-)".
- Penyebab: `triage/generator.py` membaca `evidence.metrics.conn_state`, sedangkan detektor POL-05 (`detect/detectors/zone_matrix.py`)
  menulis `evidence.metrics.conn_states` (list). Ketidakcocokan kontrak antar-modul; skema alert tidak mengatur isi metrics.
- Perubahan: helper `_conn_state_pol05()` membaca `conn_states` (fallback `conn_state`), + 1 unit test. Commit 30a3814.
- Pemilik: Arfa (triage). Detektor (Sabil) tidak diubah.
- Bukti uji ulang offline: uji/bukti/P2-triage-conn-states.txt (3 alert POL-05 asli: "(-)" -> "(SF)"); pytest 136 passed.
- Status: BELUM terpasang di runner VM-mgmt (menunggu persetujuan Arfa + merge).

## P3. harness: tujuan ikut dicocokkan + deteksi sekunder POL-06
- Gejala (T2, bukti/T2-harness-awal.md): (a) 5 alert POL-06 dihitung "FP tanpa tes penyebab"; (b) tes POL-05 b
  (office -> 203.0.113.66:53) dicocokkan dengan alert tes a (office -> 172.16.20.10:5432), waktu deteksi -2 dtk.
- Penyebab: (a) kartu beaconing/night upload/pol05-b memakai 203.0.113.66 dan kartu DNS memakai evil.test, keduanya indikator
  di feed TI lab (`intel/local_feed.txt`, `intel/local_domains.txt`). Engine BENAR membunyikan POL-06; harness hanya mengenal
  satu POL per tes. (b) `match()` hanya mencocokkan policy + src_ip, tidak memeriksa tujuan.
- Perubahan (`tests/harness.py`): alert harus cocok tujuan (bila tes punya IP tujuan); tes yang menyentuh indikator TI lab
  mengharapkan POL-06 sebagai deteksi sekunder (dari host tes, atau resolver untuk kartu DNS) dan dihitung di baris POL-06
  matriks (TP bila ada, FN bila tidak). POL-06 dari host lain tetap FP. + `tests/test_harness.py` (3 tes).
- Pemilik: Azza (harness).
- Bukti: bukti/T2-harness-awal.md (sebelum) vs bukti/T2-harness.md (sesudah), file alert yang sama bukti/T2-alerts.jsonl.
  pytest 142 passed.
- Status: hanya di clone.

## P4. POL-01: baseline per host tidak pernah terisi di runner live
- Gejala: alert POL-01 asli T2c (a-20261216-19cbd14a) berisi `baseline_p95_bytes: 0.0`. Semua alert POL-01 di simulasi 3 hari juga 0.0.
- Penyebab: `NightUploadDetector.process()` menghitung baseline 7 hari (1008 window 10 menit) hanya dari record yang diberikan
  pada panggilan itu. Runner memberi 5 menit log per polling, jadi semua window baseline bernilai 0 dan aturan "> 10× p95
  baseline host" tidak pernah aktif; POL-01 live praktis hanya "> 50 MB dalam satu window". Efek kedua: byte satu window
  10 menit yang terbaca di polling berbeda tidak dijumlahkan.
- Perubahan (`detect/detectors/night_upload.py`, `detect/app.py`): riwayat byte keluar per host per window dikumpulkan
  lintas polling, setiap koneksi dihitung sekali (uid Zeek), disimpan ke `detect/state/pol01-riwayat.json` (bertahan saat
  restart), dibuang setelah `baseline_period`. Tujuan alert diambil dari byte per tujuan seluruh window (versi pertama
  perbaikan memakai tujuan dari batch saja dan memunculkan 3 alert dengan tujuan salah di simulasi; diperbaiki sebelum commit).
  Ambang tidak diubah. + 4 unit test (`tests/test_night_upload.py`).
- Pemilik: Aura (POL-01).
- Bukti uji ulang offline: uji/bukti/P4-pol01-baseline.txt — simulasi runner atas seluruh arsip Zeek 13–16 Des (172 file),
  sebelum (worktree 546451c) vs sesudah: daftar alert identik (145), baseline p95 host office kini ~5 KB (sebelumnya 0.0).
  pytest lolos.
- Keterbatasan yang tetap: p95 dihitung atas semua window 7 hari termasuk window kosong; host yang aktif di < 5% window
  tetap ber-baseline 0. Riwayat mulai dari kosong saat dipasang (butuh 7 hari untuk penuh).
- Status: BELUM terpasang di runner VM-mgmt (menunggu persetujuan Aura + merge).

## P5. runner: lookback Loki = jendela deteksi terpanjang (T3)
- Gejala (T3): beacon 12 × 60 dtk office2 -> 203.0.113.66:80 (20:10:07–20:21:07Z, 12 koneksi SF di conn.log) tidak memunculkan
  POL-02 di runner live (hanya POL-06). Lihat bukti/T3-beacon-lambat.txt, T3-poller.txt, T3-harness.md.
- Penyebab: `detect/runner.py` membuat `LokiSource()` dengan lookback default 5m, sedangkan POL-02 butuh >= 10 koneksi dalam
  jendela 15m. Pada interval > ~30 dtk, 10 koneksi tidak pernah ada bersamaan di 5 menit log, jadi detektor tidak pernah
  melihat pola utuh. Hal yang sama membatasi POL-01 (window 10m).
- Perubahan: `Config.longest_window()` (jendela terpanjang di policy.yaml, minimal 300 dtk; sekarang 900) dipakai runner sebagai
  lookback `{job="zeek"}`; `LokiSource` memberi peringatan bila hasil query mencapai limit 5000 baris (baris tertua terpotong).
  + 1 unit test. Pemilik: Aura (runner/sources).
- Bukti uji ulang offline: bukti/T3-sim-546451c-lookback300.jsonl (0 POL-02, sama dengan live) vs bukti/T3-sim-fase4-lookback-policy.jsonl
  (POL-02 pada koneksi ke-10, 20:19:07Z). Dampak di 3 hari data (bukti/P5-lookback.txt): 2 FP siang 16 Des hilang, tetapi muncul
  3 FP POL-02 lain (office/office2 -> resolver:53, jeda acak generator, CV 0.188–0.1997) karena jendela 15 menit kini terlihat
  utuh -> lihat P6. Efek samping yang diketahui: alert POL-05 kedua untuk alur yang sama bisa tertunda sampai ~5 menit
  (record lama tetap di lookback sehingga ts alert tertahan cooldown).
- Status: BELUM terpasang di runner VM-mgmt (menunggu persetujuan Aura + merge).

## P6. policy: ambang POL-02 max_interval_cv 0.2 -> 0.15 (usulan penyetelan berbasis data)
- Gejala: FP POL-02 dari aktivitas generator dengan jeda acak (T1b: dmz -> DB/resolver CV 0.177; P5: office/office2 -> resolver
  CV 0.188–0.1997).
- Data (bukti/P5-cv-evaluasi.txt, simulasi 13–16 Des, lookback 900): CV FP sah 0.177–0.1997 (5 alert); CV beacon kartu
  (4 tes) dan uji beban S4 <= 0.00012. Dengan 0.15 dan 0.1: 0 FP, semua beacon tetap terdeteksi.
- Nilai lama 0.2, nilai baru 0.15 (perubahan terkecil yang menghapus semua FP teramati). Alasan tidak 0.1: 0.15 masih
  menerima beacon dengan jitter seragam sampai ±26%; jarak ke FP sah terendah hanya 0.027, jadi perlu dipantau.
- Pemilik: Aura (ambang POL-02), Azza (policy.yaml). **Usulan**, commit terpisah supaya mudah ditolak.
- Bukti gabungan P5+P6: bukti/P6-gabungan.txt.
- Status: BELUM terpasang (policy.yaml di VM-mgmt tidak diubah).

---

# Fase 4b — uji ulang setelah pemasangan (16 Des 2026, mulai 21:39Z)

Status pemasangan P1–P6: masuk `origin/dev` sebagai 5 commit 518aa27..ce37e73 (author Sabil; isi kode identik dengan branch fase4,
bukti/R0-prasyarat.txt). `nfw-runner` di VM-mgmt dipasang ulang dari `dev` pada **2026-12-16T21:30:00Z** (diisi manusia; log runner
"lookback 900s" tidak terjangkau dari VM-lab (*)). Pada fase 4b **tidak ada perubahan kode atau sistem**; temuan di bawah hanya usulan.

## Temuan fase 4b (usulan, belum dikerjakan)

### F1. POL-03 berbunyi dari 1 query (aturan rasio TXT tanpa jumlah minimum) — bukan regresi
- Gejala (R1b): alert POL-03 a-20261216-25b20988 (office2 -> resolver) dan a-20261216-3427aa3e (resolver -> 203.0.113.66) ber-`query_count` 1 dan 2,
  `ts` 21:44:59Z = query pertama kartu. Di T2 alert POL-03 lahir dari 39 query.
- Penyebab: `detect/detectors/dns_smuggling.py` mengelompokkan per bucket 5 menit tetap (`int(ts // 300)`); query pertama 21:44:59Z jatuh sendirian di
  bucket 21:40–21:45. Aturan "rasio TXT > 50%" tidak punya jumlah query minimum, jadi 1 query TXT berlabel panjang + acak = rasio 100% = alert.
  Kode ini tidak berubah sejak 546451c (bukti/R1b-dns-smuggling.txt); P5 tidak berperan (bucket sudah ada di lookback 5 menit).
- Dampak yang diketahui: tidak ada FP teramati (lookalike CDN generator memakai query A). Satu lookup TXT sah berlabel hash panjang akan menjadi alert high (*).
- Usulan: syarat minimal query (mis. >= 10) untuk aturan rasio TXT, atau jendela geser. Pemilik: Aura. Tidak dikerjakan.

### F2. Lookback 15 menit: bukti POL-06 bisa menggabungkan dua kejadian terpisah — efek samping P5
- Gejala (R1e): alert POL-06 a-20261216-885d8bc7 (office -> 203.0.113.66, `ts` 21:56:14Z, tes pol05 b) berisi `connections: 3`, `dst_ports: [53, 80]`,
  `window_start` 21:41:50Z: 2 koneksi beacon R1a (21:41:51Z, 21:42:01Z) ikut terhitung.
- Penyebab: `intel/detector.py` mengelompokkan semua record dalam lookback per (src, dst, feed, indikator). Dengan lookback 900 dtk record kejadian lama
  masih terbaca saat kejadian baru muncul setelah cooldown 10 menit lewat.
- Dampak: bukan alert dobel (cooldown menurut `ts` kejadian menekan ulangan kejadian lama), tetapi ringkasan ("3 kejadian") dan jendela bukti melebar.
- Gejala kedua (R2): beacon office2 -> 203.0.113.66 memunculkan 2 alert POL-06, sama seperti T3 (alert kedua lahir tepat saat cooldown 600 dtk habis,
  pada koneksi ke-11). Di T3 alert kedua berisi 5 koneksi (lookback 5 menit); di R2 berisi **11 koneksi** dengan `window_start` 22:06:34Z, termasuk koneksi
  pertama yang sudah dilaporkan alert a-20261216-d947a062. Jumlah alert tidak bertambah; bukti kedua alert tumpang tindih (uid sama).
- Usulan: POL-06 hanya memakai record yang lebih baru dari alert terakhir untuk kunci yang sama. Pemilik: Arfa. Tidak dikerjakan.

### F3. `baseline_windows` di alert POL-01 adalah konstanta, bukan jumlah window yang berisi riwayat
- Gejala (R1c/R3): alert POL-01 R1 berisi `baseline_p95_bytes: 0.0` dan `baseline_windows: 1008`, sama persis dengan T2 (sebelum P4). Pembaca alert
  mudah menyimpulkan baseline 1008 window sudah ada, padahal riwayat baru dikumpulkan sejak runner dipasang ulang 21:30Z.
- Penyebab: `baseline_windows = ceil(baseline_period / window)` (`detect/detectors/night_upload.py` baris 117, 198) = jumlah bucket 10 menit dalam 7 hari.
  p95 dihitung atas 1008 bucket termasuk yang kosong; p95 > 0 baru setelah > 5% bucket (51 bucket, ~8,5 jam aktivitas) berisi byte. Tiruan riwayat
  sejak 21:30Z (bukti/R3-pol01-baseline.txt): office3 baru 4 bucket terisi -> p95 0.0, cocok dengan alert live.
- Dampak: efek P4 belum bisa dibuktikan dari alert live sampai ~8,5 jam setelah pemasangan (*). Keputusan alert POL-01 saat ini tetap ditentukan
  minimum 50 MB (byte keluar office3 per bucket di luar kartu 714–1.431, jadi 10 × p95 akan tetap jauh di bawah 50 MB).
- Usulan: tambahkan metrik `baseline_windows_terisi` (jumlah bucket ber-riwayat) di alert. Pemilik: Aura. Tidak dikerjakan.

## Status P1–P6 setelah uji ulang fase 4b
| ID | Commit dev | Dipasang | Uji ulang live | Hasil |
|---|---|---|---|---|
| P1/P3 harness (Azza) | 518aa27 | alat uji (clone) | R1, R2, R4 | POL-06 sekunder 4/4 (R1), 5 TP (R4), 0 FP salah hitung; `--until` dipakai R4 |
| P2 triage (Arfa) | 1889719 | runner 21:30Z | R1e/R3 | host_log POL-05 "(SF)" di 3 alert live (sebelumnya "(-)") |
| P4 POL-01 (Aura) | d990230 | runner 21:30Z | R1c/R3 | POL-01 TP; p95 0.0 wajar (riwayat sejak 21:30Z); efek belum teramati live, lihat F3 |
| P5 lookback (Aura) | 9789999 | runner 21:30Z | R2, R3, R4 | beacon 12 x 60 dtk: FN (T3) -> TP koneksi ke-10; 0 alert dobel; efek samping F2 |
| P6 CV 0.15 (Aura/Azza) | ce37e73 | runner 21:30Z | R1, R2, R4 | beacon kartu tetap TP (CV <= 0.00011); 0 FP 21:30–22:31Z, tetapi jam kerja belum diamati live |
Persetujuan isi oleh pemilik belum tercatat di repo (*). Keputusan rollback ke 546451c ada di manusia; rekomendasi uji: tidak rollback.
