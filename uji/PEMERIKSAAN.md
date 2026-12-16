# PEMERIKSAAN independen fase 4 (T0–T7) dan fase 4b (R1–R5)

Pemeriksa: sesi Claude Code baru (tidak ikut menguji), atas permintaan Sabil (`~/prompt-4-cek.md`).
Waktu: 2026-12-16 22:47–23:00 UTC (05:47–06:00 WIB 17 Des). Clone `~/fpk-uji`, branch `fase4` @ 9bec3f7, origin/dev @ ce37e73.
Mode: baca + uji ulang ringan. Laporan **tidak** diperbaiki; tidak ada commit. Satu-satunya perintah yang mengubah keadaan: `lab-test.sh`
(diminta butir 3), lihat "Jejak pemeriksa" di akhir.

Tingkat: **KRITIS** = salah/berbahaya · **PENTING** = tidak didukung bukti / tidak cocok dengan bukti · **KECIL** = gaya, typo, ketepatan kecil.
Nomor baris = `laporan/LAPORAN.md` @ 9bec3f7 kecuali disebut lain. Klaim pemeriksa yang belum diverifikasi ditandai (*).

## Ringkasan

| Tingkat | Jumlah |
|---|---|
| KRITIS | 2 |
| PENTING | 6 |
| KECIL | 12 |

**Lima temuan teratas**
1. **K1** — bab 2.2 baris 87: "VNet Azure tidak menyediakan port mirroring" salah (Azure Virtual Network TAP ada).
2. **K2** — bab 2–4 masih menggambarkan runner lama 546451c (lookback 5 menit, CV ≤ 0,2, "P5 belum terpasang") sebagai sistem sekarang; bertentangan dengan 4.11.
3. **PN1** — "persetujuan manusia" di T5: `nfw-respon setujui --oleh sabil` dijalankan oleh Claude Code (`uji/tools/t5-respon.sh` baris 24), tidak disebut di laporan.
4. **PN2** — tabel R4 (baris 646–647): 5 angka tidak cocok dengan `R4-fp.txt` (meleset 1).
5. **PN3** — batas query Loki (baris 624–625, 789): puncak sebenarnya 4.100 baris/15 mnt (82% limit), bukan 3.890 (78%); margin 1,2×, bukan 1,3×.

Hal yang **terbukti cocok** (rinci di bagian "Yang diperiksa"): matriks TP/FP/FN/TN T1, T2, T3, T5, T6, R1, R2, R4 dapat direproduksi; ekspor ulang
Loki R1/R2 identik byte demi byte (setelah urut) dengan bukti; hitungan P6 (±34,6% / ±26% / 0,027) benar; diff kode `origin/dev`↔`fase4` di luar
`uji/` `laporan/` kosong; pytest 144 lolos; tidak ada tanda "lolos dengan curang"; sistem sudah pulih; tidak ada rahasia atau IP publik di `laporan/` `uji/`.

---

## Temuan KRITIS

### K1. Klaim Azure tidak menyediakan port mirroring
- **Lokasi:** `laporan/LAPORAN.md:87` (bab 2.2).
- **Isi klaim:** "Seluruh lab ada di satu VM karena VNet Azure tidak menyediakan port mirroring maupun mode promiscuous; di dalam satu VM titik salin ke sensor sepenuhnya bisa dikendalikan."
- **Bukti:** Azure Virtual Network TAP ada (pratinjau, wilayah terbatas) dan hanya menyalin trafik NIC VM (sumber: keterangan manusia di prompt pemeriksaan; tidak dicek ulang ke dokumentasi Azure di sesi ini (*)). Lab NFW berupa network namespace di dalam **satu** VM; trafik antar-namespace tidak pernah melewati NIC VM, jadi VNet TAP pun tidak akan melihatnya. Alasan yang benar untuk desain ini adalah topologi namespace, bukan ketiadaan fitur Azure.
- **Usulan teks:** "Azure menyediakan Virtual Network TAP (pratinjau, wilayah terbatas), tetapi fitur itu hanya menyalin trafik NIC VM. Trafik antar-namespace di dalam satu VM tidak melewati NIC, sehingga tidak terlihat oleh TAP. Karena itu salinan paket dibuat di kernel router lab (`nft dup` di hook ingress setiap port), dan seluruh lab ditempatkan di satu VM agar titik salin sepenuhnya dikendalikan."

### K2. Deskripsi sistem di bab 2–4 masih runner lama (546451c), padahal ce37e73 berjalan sejak 21:30Z
Kalimat berikut ditulis dalam kala kini dan sekarang **salah** untuk sistem yang berjalan; 4.11 dan 5.1 sudah benar, sehingga laporan bertentangan dengan dirinya sendiri.

| Baris | Isi sekarang | Bukti bahwa sudah berubah | Usulan teks |
|---|---|---|---|
| 105 (diagram 2.3) | "query tiap 30 dtk (lookback 5 menit)" | `detect/runner.py:142` `lookback = longest_window()` = 900 dtk; log runner 21:30:15Z "lookback 900s" (diamati manusia) | "query tiap 30 dtk (lookback = jendela terpanjang di policy, kini 15 menit; sebelum 21:30 UTC 16 Des: 5 menit)" |
| 124 (2.4) | "Runner ... lookback 5 menit … beacon 60 dtk lolos (T3 FN); perbaikan P5 belum terpasang" | idem; R2 TP (`R2-harness.md`) | "lookback mengikuti jendela terpanjang di policy (15 menit, P5). Sebelum P5 (runner 546451c) beacon 60 dtk lolos (T3 FN); setelah dipasang 21:30 UTC terdeteksi (R2)." |
| 169 (3.5 tabel) | POL-02 "CV ≤ 0,2" | `policy/policy.yaml` origin/dev: `max_interval_cv: 0.15` (ce37e73) | "CV ≤ 0,15 (sebelum 21:30 UTC 16 Des: 0,2; P6)" |
| 193 (3.9) | "commit 546451c … membaca `{job="zeek"}` 5 menit terakhir" | idem | "sejak 21:30 UTC 16 Des commit ce37e73 (sebelumnya 546451c): membaca `{job="zeek"}` sepanjang jendela terpanjang di policy (900 dtk) …" |
| 239 (4.1) | "Perbaikan engine **tidak dipasang** ke VM-mgmt." | 5.1 baris 722–723 | "Selama T0–T7 perbaikan engine tidak dipasang; Sabil memasangnya 21:30 UTC (4.11)." |
| 391 (4.5) | "Batas praktis runner sekarang: beacon > ±30 dtk tidak terdeteksi" | R2 | "Batas praktis runner 546451c: …" + rujukan ke 4.11 (batas kini ±100 dtk) |
| 392–396 (4.5) | "diuji ulang offline, **belum terpasang**" / "DIPERBAIKI offline (P5, menunggu persetujuan Aura)" | R2 | tambahkan: "Kemudian dipasang 21:30 UTC dan diuji ulang live: TP (R2, 4.11)." |

Hal yang sama (status kedaluwarsa) di `uji/PERUBAHAN.md`, lihat KC1.

---

## Temuan PENTING

### PN1. "Persetujuan manusia" pada T5 dijalankan oleh Claude Code, tidak disebut
- **Lokasi:** baris 43 ("Blokir hanya lewat `nfw-respon` setelah disetujui manusia"), 3.13 baris 211, 4.7 baris 444 dan 454 ("dengan penyetuju `sabil`").
- **Isi klaim:** lingkaran perbaikan diuji dengan persetujuan manusia; jejak Loki mencatat penyetuju `sabil`.
- **Bukti:** `uji/tools/t5-respon.sh` baris 24: `rec "sudo nfw-respon setujui $AID --oleh sabil --durasi 10m"`; skrip dijalankan sesi Claude Code (Lampiran D). `--oleh` adalah teks bebas, jadi jejak `sabil` di `T5-jejak-loki-daftar.txt` tidak membuktikan manusia yang menyetujui. Ini diizinkan (CLAUDE.md aturan 2), tetapi laporan menjadikan "persetujuan manusia" ciri utama desain.
- **Usulan teks (4.7, setelah tabel):** "Pada uji ini perintah `setujui` dijalankan oleh Claude Code atas izin tertulis Sabil untuk alert uji; nama penyetuju (`--oleh sabil`) adalah teks bebas. Uji T5 membuktikan mekanisme usul → setujui → uji → cabut, bukan bahwa hanya manusia yang dapat menyetujui." Pertimbangkan juga baris Bab 6: "`--oleh` tidak diautentikasi; siapa pun dengan sudo di VM-lab dapat menyetujui atas nama siapa pun."

### PN2. Tabel R4: angka kelompok koneksi tidak cocok dengan bukti
- **Lokasi:** baris 646–647 (tabel R4).
- **Isi klaim → bukti (`uji/bukti/R4-fp.txt`, keluaran `r4_cv_scan.py` 22:29:13Z):**

  | Kelompok | Laporan: koneksi / jendela ≥10 / lolos interval | Bukti |
  |---|---|---|
  | office3 → web 172.16.10.10:80 | 117 / 108 / — | **118 / 109** / 109 |
  | office3 → resolver :53 | 124 / 115 / 83 | **125 / 116 / 84** |
- Baris dmz (17 / 0, jeda 145–287 dtk) dan "tanpa allowlist 6 dan 3 alert" cocok. Angka laporan kemungkinan dari run lain yang tidak tersimpan.
- **Usulan:** ganti dengan 118 / 109 dan 125 / 116 (84), atau simpan keluaran run yang dipakai sebagai bukti.

### PN3. Batas query Loki: puncak dihitung dari langkah 15 menit yang tidak tumpang tindih
- **Lokasi:** baris 624–625 (R3), 789 (bab 6).
- **Isi klaim:** "Puncak `{job="zeek"}` per 15 menit sejak 13 Des: 3.890 baris (15 Des 04:30 UTC) … Trafik 1,3× puncak itu akan memotong"; bab 6: "78% limit".
- **Bukti:** `R3-loki-limit.txt` memakai `step=900`, jadi hanya jendela 15 menit yang berbatasan dengan :00/:15/:30/:45. Runner membaca jendela geser. Query ulang (hanya baca) `sum(count_over_time({job="zeek"}[15m]))` `step=60`, 13 Des 00:00Z–16 Des 21:59Z: **puncak 4.100 baris pada 15 Des 04:34Z** (4.088 pada 04:35, 4.041 pada 04:33). Runner memang membaca seluruh `{job="zeek"}` tanpa filter (`detect/sources.py:80`).
- **Usulan teks:** "Puncak jendela geser 15 menit sejak 13 Des: 4.100 baris (15 Des 04:34 UTC, uji beban S4), 82% limit 5.000; trafik ±1,2× puncak itu akan memotong baris tertua." Bab 6: "4.100 baris (82% limit)".

### PN4. Efek samping P5 "alert POL-05 kedua tertunda ±5 menit" tanpa bukti
- **Lokasi:** baris 740; `uji/PERUBAHAN.md` bagian P5 ("Efek samping yang diketahui").
- **Bukti:** tidak ada di `uji/bukti/` (grep "tertunda/tertahan" kosong). `P5-lookback.txt` hanya menunjukkan alert POL-05 14 Des 13:53:56Z berpindah urutan dengan `ts` yang **sama**, bukan tertunda.
- **Usulan:** tandai (*) ("dugaan dari cara kerja cooldown, belum teramati"), atau tambah bukti simulasi.

### PN5. Author 14 commit branch `fase4` membocorkan nama host internal VM dan tidak menunjukkan pembuatnya
- **Lokasi:** `git log origin/dev..fase4` (bf8a241 … 9bec3f7), juga `~/fase4.bundle` dan `~/fase4b.bundle`.
- **Bukti:** author/committer semua commit: `Ubuntu <user-admin@VM-lab.<hash>.px.internal.cloudapp.net>` (nama user dan hash disamarkan di sini). Bila `uji/` dan `laporan/` dimasukkan ke repo publik dengan riwayat ini, nama host internal Azure dan nama user admin ikut terbit, dan author "Ubuntu" tidak sesuai aturan kredit (pekerjaan Claude Code atas nama Sabil).
- **Usulan:** jangan memasukkan riwayat `fase4` apa adanya. Masukkan `uji/` dan `laporan/` sebagai commit baru atas nama Sabil (mis. squash), dengan baris `Co-Authored-By: Claude …` dan catatan "disusun saat pengujian fase 4 dengan bantuan Claude Code". Keputusan manusia.

### PN6. Empat alert dari `lab-test.sh` T7 tidak dijelaskan di mana pun
- **Lokasi:** 4.9 (baris 508–510), 4.10 baris 519–520 ("alert dari uji manual … sudah dicocokkan satu per satu"), 7 butir 3 ("38 alert asli").
- **Bukti:** `SEMUA-alerts.jsonl` berisi 38 alert; 34 ada di file harness T1/T2/T3/T5/T6. Empat sisanya tidak masuk jendela harness mana pun dan tidak disebut di bukti lain: a-20261216-607a1159 (POL-05 20:43:50Z), -061eda02 (POL-06 20:43:51Z), -8d88401e (POL-05 20:43:51Z), -727611d7 (POL-05 medium 20:43:52Z). Jam dan alurnya sama dengan pola `lab-test.sh` yang dijalankan T7 20:43:48Z (`T7-pemulihan.txt` baris 40).
- **Usulan teks (4.9):** "`lab-test.sh` T7 (20:43:48Z) memunculkan 4 alert uji manual (POL-05 ×3, POL-06 ×1, 20:43:50–52Z), pola yang sama dengan T0; bukan FP trafik normal."

---

## Temuan KECIL

| ID | Lokasi | Isi | Bukti | Usulan |
|---|---|---|---|---|
| KC1 | `uji/PERUBAHAN.md:4` dan bagian P1–P6 ("Status: BELUM terpasang", "hanya di clone"); `uji/PROGRESS.md:3` | "Belum ada yang di-push"; status P2/P4/P5/P6 belum terpasang | bagian fase 4b di file yang sama dan origin/dev 518aa27..ce37e73 | tambahkan di tiap status "→ masuk dev <commit>, dipasang 21:30Z (lihat fase 4b)" |
| KC2 | 4.10 baris 524, 526 (sumber TN POL-01 "T5", TN POL-03 "T5"); bab 6 baris 795 | TN POL-01/POL-03 dari jendela T5; "lookalike POL-03 hanya diuji offline" | `activity.jsonl`: lookalike di jendela harness T5 = `generator.sh selftest` + `backup-now` **T6** 20:35:08–09Z (POL-03 CDN, POL-01 backup). Jadi POL-03 lookalike sempat diuji live sekali (TN). | sebut "jendela harness T5 (aktivitas `selftest`/`backup-now` T6 20:35Z)"; bab 6: "lookalike POL-03 live hanya 1 kejadian (selftest T6, TN); pola jam kerja hanya offline" |
| KC3 | 4.10 baris 533 | "11–30 dtk (`T3-poller.txt`, 4 alert)" | `T3-poller.txt` berisi **13** alert (T3, T4, T5, lab-test T6), latensi 11–30 dtk | "13 alert" |
| KC4 | 7 baris 811 | "alert terlihat di Loki 11–37 dtk" | `R-poller.txt`: alert POL-06 sekunder 2 dan 12 dtk | tambahkan "alert utama" atau tulis 2–37 dtk |
| KC5 | 4.4 tabel baris 313–314 | batas atas latensi pol05 a dan b "≤ 69 dtk" | ekspor `T2e` 19:59:44Z: a 19:58:31Z → ≤ 73; b 19:58:33Z → ≤ 71; c → ≤ 69 | 73 / 71 / 69 |
| KC6 | bab 6 baris 785, 5.1 baris 741, 4.11 baris 656 | "jarak ambang ke FP sah terdekat 0,027 (CV 0,17717)" | FP CV 0,17717 hanya muncul dengan lookback 300 (`P4-sim-sesudah`); dengan konfigurasi yang terpasang (lookback 900) FP terdekat CV 0,18863 (`P5-cv-evaluasi.txt`) → jarak 0,039. Angka 0,027 lebih konservatif, bukan salah. | tambahkan "(teramati pada lookback 300; dengan lookback 900: 0,039)" |
| KC7 | bab 6 baris 785 | "Malware yang memakai jitter ±30% (lazim di framework C2) (*) kini lolos" | rumus j/√3 benar untuk jitter **simetris** ±j. Banyak framework C2 memakai jitter satu sisi (interval acak antara T·(1−j) dan T) (*); untuk j = 30% CV ≈ j/(√3·(2−j)) ≈ 0,10 → masih terdeteksi pada 0,15. | sebut model jitternya: "jitter simetris ±30% kini lolos; jitter satu sisi 30% (CV ≈ 0,10) masih terdeteksi (*)" |
| KC8 | 7 baris 819 | "(GRAFANA-01..07) (*)" | GRAFANA-08 ada di 4.11 dan SS-TERMINAL | "GRAFANA-01..08" |
| KC9 | `laporan/SS-TERMINAL.md:346–374` | SS-25..SS-27 diletakkan setelah tabel Grafana | — | pindahkan sebelum "Uji ulang fase 4b" |
| KC10 | `uji/PERUBAHAN.md` bagian P4 | "seluruh arsip Zeek 13–16 Des (172 file)" | `P4-pol01-baseline.txt`: "dari 174 file" | 174 |
| KC11 | `tests/harness.py` (518aa27, milik Azza), blok deteksi sekunder POL-06 | komentar: "alert POL-06 dari host tes … ke tujuan tes / resolver"; kode tidak memeriksa `dst_ip`/indikator | Semua alert POL-06 yang diserap di T2, R1, R2, R4 ber-dst 203.0.113.66 atau resolver (diperiksa), jadi angka tidak terpengaruh. Tetapi alert POL-06 dari host tes ke indikator lain (mis. IP Feodo nyata) dalam jendela tes akan dihitung TP, bukan FP. | usulan untuk Azza: syaratkan `dst_ip` ∈ {tujuan tes, resolver} atau indikator ∈ feed lab + 1 tes; atau samakan komentarnya dengan kode |
| KC12 | `uji/bukti/SIM-validasi.txt:3`, `T3-beacon-lambat.txt:50`, `P4-pol01-baseline.txt:7`; commit 518aa27..ce37e73 | path `/home/<user-admin>/...` memuat nama user admin VM; commit P1–P6 di dev atas nama crosss78 tanpa catatan bantuan Claude Code | bukan rahasia, tetapi repo publik dan SSH NSG terbuka ke semua sumber (bab 2.1) | ganti path dengan `~/fpk-uji/...` (opsional); catat bantuan Claude Code di deskripsi PR/merge berikutnya (riwayat yang sudah di-push tidak perlu ditulis ulang) |

---

## Tanda (*) yang bisa dihapus / diubah

Berdasarkan "Keadaan" di prompt (diamati manusia di VM-mgmt: log runner 21:30:15Z "Input : http://127.0.0.1:3100 (job=zeek lookback 900s, job=nfw-health)", status active tanpa error, `detect/state/pol01-riwayat.json` ada sejak 21:31Z) dan pemeriksaan ini:

| Lokasi | Sekarang | Usulan |
|---|---|---|
| LAPORAN 547 | "Log runner ("lookback 900s") tidak terjangkau dari VM-lab (*); pemasangan diverifikasi tidak langsung …" | "Log runner 21:30:15 UTC menampilkan `job=zeek lookback 900s`; service active tanpa error (diamati Sabil di VM-mgmt). Isi alert juga sesuai (R2, R3)." — hapus (*) |
| LAPORAN 688 | "Log runner di VM-mgmt sebaiknya diperiksa manusia untuk error (*)" | "Log runner sudah diperiksa manusia saat pemasangan: tanpa error. Pantau baris `[WARN] query Loki mencapai limit`." — hapus (*) |
| LAPORAN 813–814 | "Baseline POL-01 (P4) sudah dikumpulkan sejak pemasangan" (tanpa bukti langsung) | tambahkan "state `detect/state/pol01-riwayat.json` ada sejak 21:31 UTC (diamati manusia)"; p95 > 0 tetap (*) (baris 615, 731) |
| LAPORAN 427 | "keduanya **tidak teruji** di fase 4 (*)" | sudah terverifikasi: `tests/test_sensor_health.py` hanya punya 5 tes (policy, durasi, capture loss, drop Suricata, bentuk alert), tanpa disk/namespace → hapus (*) |
| `uji/PERUBAHAN.md:91`, `uji/PROGRESS.md:36`, `:51` | "log runner … tidak terjangkau dari VM-lab (*)" | ganti dengan pengamatan manusia di atas, hapus (*) |

Tetap (*): baris 28–37 (ketentuan dosen), 615 (perkiraan p95 > 0), 657 (pengamatan jam kerja), 724/826 (persetujuan pemilik), 731 (efek P4 live), 773 (penggantian kunci lama), 785 (jitter C2), 787 (lookup TXT sah), 819 (screenshot Grafana belum diambil), 912.

---

## Yang diperiksa dan hasilnya

### 1. Bukti vs laporan

**Matriks dihitung ulang dari file bukti** (`tests/harness.py` di clone, `--until` = jam "Dibuat" laporan aslinya, karena run log sekarang memuat tes yang lebih baru):

| Jendela | Perintah ulang (ringkas) | Hasil vs file bukti |
|---|---|---|
| T1 | `--since 17:40 --until 19:40 --alerts T1-alerts.jsonl` | identik |
| T2 | `--since 19:41 --until 20:09:36 --alerts T2-alerts.jsonl` | identik (POL-01..05 7 TP, POL-06 4 TP, 0 FP, TN 1) |
| T3 | `--since 20:10 --until 20:31:16` | identik (POL-02 FN, POL-06 1 TP, POL-07 2 "FP" = T4) |
| T5 | `--since 20:31 --until 20:41` | identik |
| T6 | `--since 20:41:30 --until 20:47` | identik kecuali jumlah kejadian lookalike (3 → 11): harness asli jalan 20:43, sebelum kejadian 20:43–20:47 tercatat. Tidak memengaruhi TN. |
| R4 | `--since 21:30 --until 22:31:12` | identik kecuali kejadian lookalike 122 → 123 (sebab sama) |
| T2-harness-awal | dibaca | 5 POL-06 FP; tes POL-05 b dicocokkan ke alert tes a (1caba44a, −2 dtk) — sesuai klaim P3 |

Ringkasan 4.10 dijumlahkan ulang dari harness T1–T6: POL-01 1/0/0/2, POL-02 1/1/0/5, POL-03 1/0/0/1, POL-04 2/0/0, POL-05 6/0/0, POL-06 5/1/0, POL-07 2/0/0 — **cocok** (dengan catatan KC2 soal asal TN T5).

**Ekspor ulang Loki** (`uji/tools/ekspor-alert.sh`, 22:53:40Z): R1 21:40:00–22:06:27Z = 13 alert, R2 22:06:00–22:31:00Z = 3 alert. Isi penuh (setelah `jq -cS` + urut) **identik** dengan `R1-alerts.jsonl` dan `R2-alerts.jsonl`. Harness atas ekspor ulang = `R1-harness.md` / `R2-harness.md` (selain baris "Dibuat").

**Angka lain yang dicocokkan dan benar:** T2 tabel (CV 0,00013; 39 query, TXT 76,9%; 83.900.584 byte; MAC 02:bb:dc:f7:8f:e6; batas atas 99/127/75/93 dtk); T3 (12 SF, interval 60,012–60,018; POL-06 kedua 5 koneksi; simulasi POL-02 20:19:07Z dilaporkan 20:19:30Z); T4 (alert 20:25:06Z/20:27:25Z, latensi 30/11 dtk, pcap 20:26:30.168); T5 (20 peristiwa nfw-respon); T6 (counter drop 9 paket); SEMUA 38/38 validator; SIM-validasi 5 alert sama; R1 (latensi 20/17/27/33/33–37 dtk, POL-02 12 koneksi CV 0,00011, koneksi ke-10 21:41:40Z, POL-03 `query_count` 1 dan 2, bucket 21:40, host_log "(SF)" ×3, POL-06 R1e `window_start` 21:41:50Z `dst_ports` [53,80]); R2 (POL-02 22:15:34Z, terlihat 22:15:54Z, 10 koneksi, rerata 60,012, CV 0,00001; POL-06 kedua 11 koneksi, tepat 600 dtk); R3 (office3 4 bucket, p95 0,0, 51 bucket ≈ 8,5 jam; 21:30Z + 8,5 jam = 06:00Z); R4 (16 kunci sim = live, 12 `ts` sama, 4 beda 10–23 dtk; tanpa allowlist 6 + 3 POL-02); P4 (145 alert identik; p95 office 0,0 → ~5 KB); P6 gabungan (POL-02 10 → 7, semua beacon tetap; +3 POL-05 +1 POL-06 pada 13 Des 20:53Z); Lampiran A (`git shortlog`: 77 commit, 30+3, 11+6+3, 8+1, 7+1, 7); fakta VM-lab (australiaeast, Standard_B2as_v2, 2 vCPU, ±8 GB RAM, fs root 61G, Ubuntu 24.04.5, Zeek 8.0.12, Suricata 7.0.3, 15 paket ditahan); 3 entri allowlist ber-`reason`, 6 perangkat, 7 rule Suricata, 14 panel dashboard.

**Hitungan pertukaran P6** (`P5-cv-evaluasi.txt`): interval = T·(1+U), U seragam di [−j, j] → simpangan baku T·j/√3, CV = j/√3. CV 0,2 → j = 0,2·√3 = 0,346 (±34,6%); CV 0,15 → j = 0,260 (±26%). FP sah terendah CV 0,17717 → jarak 0,02717 ≈ 0,027. **Benar** (catatan konteks: KC6, KC7). Pemilihan 0,15 memakai data yang sama dengan evaluasinya (5 FP, 4 kartu beacon tanpa jitter + S4), jadi data hanya mendukung sisi FP; sisi deteksi beacon ber-jitter belum punya data — sudah diakui di bab 6.

### 2. Perubahan kode (546451c..origin/dev)

- `git diff --stat 546451c origin/dev`: 14 file, +334/−20. Termasuk f4cd75b (fase 3 Sabil, sebelum fase 4: `docs/pipeline.md`, `pipeline/nfw-runner.service`, tanpa `.py`), yang memang tidak butuh entri PERUBAHAN.
- `git diff origin/dev fase4 -- . ':!uji' ':!laporan'`: **kosong**.
- Setiap perubahan kode punya entri PERUBAHAN: P1/P3 `tests/harness.py`+`tests/test_harness.py`; P2 `triage/generator.py`+`triage/test_triage.py`; P4 `detect/detectors/night_upload.py`, `detect/app.py`, `tests/test_night_upload.py`; P5 `detect/config.py`, `detect/runner.py`, `detect/sources.py`, `tests/test_config.py`; P6 `policy/policy.yaml`.
- **Tanda curang — tidak ditemukan:**
  - Tes: hanya **penambahan** (9 tes baru: 1+3+4+1); tidak ada assert lama yang diubah atau dihapus. pytest 135 → 144.
  - P1 (`--until`): hanya memperluas jendela; tanpa `--until` perilaku sama. Logika TP/FN tidak disentuh.
  - P3: pencocokan tujuan **memperketat** (membuang salah cocok POL-05 b). Deteksi sekunder POL-06 memindahkan 5 alert dari FP ke TP; semuanya alert ke 203.0.113.66/resolver dari host tes dan memang bunyi yang benar untuk indikator feed lab. Kelonggaran kode dicatat di KC11, tanpa efek pada angka.
  - P6: ambang diubah dengan data (`P5-cv-evaluasi.txt`), sebagai commit terpisah, dengan pertukaran yang ditulis terbuka. Allowlist dan detektor tidak diubah; TN lookalike tetap berasal dari allowlist lama (dibuktikan simulasi tanpa allowlist T1/R4).
  - P2/P4/P5: memperbaiki cacat nyata dengan bukti sebelum/sesudah pada data yang sama.
- **pytest di clone:** `.venv/bin/python -m pytest -q` → `144 passed in 1.54s`.
- **/opt/nfw VM-lab:** `find /opt/nfw -newermt '2026-12-16 17:00'` kosong → tidak ada file yang diganti selama fase 4/4b, jadi tidak perlu `.pre-fase4` (dan memang tidak ada). `lab/`, `sensor/`, `response/nfw_respon.py` sama dengan repo (selain cadangan lama `*.pre5.bak`, `*.pre-fw.bak` dari sebelum fase 4). Kartu dijalankan dari clone `~/fpk-uji/scenarios` (tidak dipasang ke `/opt/nfw/scenarios`). `/etc/nfw/fw-mode` terakhir diubah 20:42:51Z (T6 kembali ke audit).

### 3. Keadaan sistem (22:56Z)

| Pemeriksaan | Hasil |
|---|---|
| `/etc/nfw/fw-mode` | `audit` |
| `nfw-respon daftar` | 9 entri, semua `rolled_back`, 0 `applied` |
| `ip netns list` | tanpa `dev-*` |
| `cek-namespace.sh` | 0 TERTINGGAL |
| `systemctl is-active` nfw-lab, zeek-sensor, suricata-sensor, pcap-ring, netflow-collector, netflow-exporter, alloy, sensor-health.timer, nfw-generator, nfw-respon-kedaluwarsa.timer | 10 × `active`; 0 unit `failed` |
| `lab-test.sh` 22:56:47–22:56:55Z | 5/5 PASS ("selesai: 0 gagal"); 0 tabel `labtest` tersisa |
| Alert engine 22:31:13Z–23:00:24Z | hanya 4 alert dari `lab-test.sh` pemeriksa (lihat jejak); 0 alert lain sejak R4 |

### 4. Kebersihan

- `grep -rnE '20\.[0-9]+\.[0-9]+\.[0-9]+|password|token|@gmail|BEGIN .*KEY' laporan/ uji/`: tidak ada temuan di luar tanggal. Semua IPv4 di `laporan/` `uji/` adalah 10.50.0.x, lab (192.168.10.x, 172.16.x, 203.0.113.x) atau 127.0.0.1. Tidak ada isi `app.pgpass`, `*.key`, `*.pem`; `/etc/nfw/web/` hanya muncul sebagai argumen `nginx -c …conf` di daftar proses.
- `du -sh`: `uji` 2,2 MB, `laporan` 112 KB. **Tidak ada file > 1 MB** (terbesar `P5-sim3d-lookback900.jsonl` 240 KB). `uji/tools/__pycache__` tidak ter-commit (`.gitignore`).
- Catatan di luar repo: lihat PN5 (author commit) dan KC12 (path home).

### 5. Laporan

- Struktur bab 1–8 dan lampiran A–D sesuai skill `laporan-nfw`. Wajib vs pilihan desain dipisah (1.3; T5/T6 ditandai pilihan desain).
- Nama dan NRP di 1.4 sama dengan `README.md`. Peta akun git di Lampiran A sama dengan `git log` (Aura = Aura / aura syahzanani / swiftiesbwery, email sama). Perbaikan fase 4 ditandai "persetujuan pemilik belum tercatat (*)".
- Gambar: 43 path gambar di `LAPORAN.md` = 43 path di `SS-TERMINAL.md` (SS-01..35, GRAFANA-01..08), tanpa selisih.
- Perintah SS-TERMINAL: 35 perintah, tidak satu pun memakai `sudo`, `systemctl`, `rm`, `tee`, redirect tulis, `curl`, atau skrip. Lima dipilih acak (`shuf --random-source`: SS-02, SS-12, SS-14, SS-18, SS-26) + SS-33 dijalankan: semua rc=0, hanya membaca `uji/bukti/`, output sesuai "Yang harus terlihat". SS-33 menampilkan cek dobel R1: (a) 0, (b) 0 — sesuai; pasangan berbagi uid baru muncul di R2/R4.
- Klaim Azure: K1. Tidak ada kalimat lain soal mirroring Azure di `laporan/` atau `uji/`.

---

## Jejak pemeriksa (yang mengubah keadaan)

| Jam UTC (WIB) | Perintah | Dampak | Pemulihan |
|---|---|---|---|
| 22:56:47–22:56:55 (05:56 WIB 17 Des) | `cd ~ && sudo /opt/nfw/lab/lab-test.sh` | trafik uji lab-test; 4 alert uji manual di Loki: a-20261216-dd8de7cf (POL-05 office→dmz:9000, 22:56:48Z), a-20261216-4da33077 (POL-06 data→203.0.113.66, 22:56:50Z), a-20261216-3fc6211d (POL-05 data→203.0.113.66:9001, 22:56:50Z), a-20261216-1f0ca0e5 (POL-05 medium dmz→office:22 S0, 22:56:51Z). **Bukan FP trafik normal**; abaikan saat menilai pengamatan jam kerja. | lab-test menghapus aturan sementaranya sendiri (0 tabel `labtest`) |

Selain itu hanya query baca ke Loki (ekspor alert R1/R2, `count_over_time` langkah 60 dtk), metadata Azure lokal (`location`, `vmSize`), dan harness/pytest
di scratchpad. Tidak ada commit, push, perubahan `/opt/nfw`, nfw-respon, sensor, atau fw-mode.
