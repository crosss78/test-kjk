# PROGRESS fase 4

Clone: ~/fpk-uji, branch lokal `fase4` dari dev f4cd75b (kode runner di VM-mgmt: 546451c).
Lingkungan Python: .venv (pip di-bootstrap dari wheel paket python3-pip-whl yang diunduh, karena `apt install python3.12-venv`
akan meng-upgrade interpreter python3.12 sistem; tidak dilakukan). pytest awal: 135 passed.

| ID | Uji | Status | Jam UTC | Bukti | Commit |
|---|---|---|---|---|---|
| T0 | Prasyarat | PASS | 18:48:21–18:48:36 | bukti/T0-prasyarat.txt | c36cbfa |
| T1 | FP trafik normal | PASS (0 FP live; T1b offline siang: 2 FP POL-02, lanjut di T3) | 17:40–19:40 (ekspor 19:41) | bukti/T1-*.{txt,md,jsonl}, T1b-* | c36cbfa |
| T2 | Kartu serangan | PASS (5 kartu TP; harness diperbaiki P3) | 19:41:45–19:58:37, harness 20:08:44 | bukti/T2*.txt, T2-harness.md | aef6154 |
| T3 | Batas jendela deteksi | GAGAL live (FN, hipotesis terbukti) -> DIPERBAIKI offline (P5) | 20:10:07–20:31:16 | bukti/T3-*.txt, P5-*, P6-* | 24d13f3, 470eaaf |
| T4 | POL-07 kondisi gagal | PASS: s1 (20:24:47–20:26:24), s2 (20:26:29–20:28:27), s3 (20:15:07); s4 LEWATI (keputusan Sabil) | 20:15–20:28 | bukti/T4-*.txt | 0c7e88c |
| T5 | Lingkaran respon alert asli | PASS (4/4 jenis, semua rolled_back) | 20:31:23–20:33:29 | bukti/T5-*.txt/json | eb7371c |
| T6 | Mode enforce | PASS (lab-test 5/5, 3/3 alur terlarang diblok + POL-05 medium, generator 32 rc=0, kembali audit 20:42:51) | 20:33:44–20:43:22 | bukti/T6-*.txt/md/jsonl | 108aaed |
| T7 | Pemulihan akhir | PASS | 20:43:48–20:44:01 | bukti/T7-pemulihan.txt | 108aaed |

## Catatan
- T0: lab-test.sh (18:48:21–18:48:30Z) membuat trafik uji office->dmz:9000, data->203.0.113.66:9001, dmz->office:22.
  Alert yang lahir dari trafik ini BUKAN FP trafik normal (uji manual).
- T1: harness menghitung 5 FP, semuanya uji manual tanpa run log (POL-05 17:44:35Z; lab-test T0 18:48Z). Rinci: bukti/T1-analisis.md.
- T1b (offline, data jam kerja): 2 FP POL-02 dari web_to_db generator. Hipotesis: lookback 5m memperkecil sampel CV. Uji di T3.
- T2: semua kartu TP. POL-01 severity high (02:50 WIB). Harness awal: 5 FP POL-06 + salah cocok POL-05 b -> P3.
- Temuan T2c: baseline_p95_bytes 0.0 -> baseline POL-01 tidak pernah terisi di runner live -> perbaikan P4 (riwayat per host).
- Temuan T2e: triage POL-05 host_log '(-)' -> P2.
- T4 skenario 4 (stop alloy) LEWATI atas keputusan Sabil: insiden nyata 2026-12-16T16:42:31Z (23:42 WIB) sudah membuktikan alert POL-07 'alloy deactivating' -> triage TP/P1 ujung ke ujung (CLAUDE.md). Menghindari jeda pipeline tambahan.
- T4 skenario 3: tests/test_sensor_health.py 5/5 OK, validator sampel 1/1; TEST-PLAN menyebut ambang disk >80% dan salah namespace, tetapi tidak ada unit test untuk keduanya (dicatat, bukan GAGAL).
- P5 (lookback): lookback 900 menghapus 2 FP siang 16 Des tapi memunculkan 3 FP POL-02 lain (office DNS, CV 0.19) di 3 hari data. Evaluasi ambang CV 0.15/0.1 berjalan (P5-cv-evaluasi.txt). Ambang TIDAK diubah tanpa persetujuan Aura/Azza.
- T4 s1/s2 dijalankan saat menunggu batas harness T3 (kartu T3 sudah selesai 20:21:07); alert POL-07-nya muncul di jendela harness T3 dan dijelaskan di T3.
- T6: POL-06 sekunder tes b (office->203.0.113.66:53, 20:41:40Z) tidak muncul karena cooldown 10 mnt dari alert POL-06 20:31:49Z (uji T5 blok_ip); bukti di T6-enforce.txt 20:43:22Z.
- Laporan: `laporan/LAPORAN.md` (bab 4 = hasil uji), daftar screenshot `laporan/SS-TERMINAL.md` (27 terminal + 7 Grafana).

# PROGRESS fase 4b — uji ulang langsung setelah perbaikan dipasang

Keadaan (diisi manusia): P1–P6 masuk origin/dev sebagai 5 commit 518aa27..ce37e73 (author Sabil); nfw-runner di VM-mgmt dipasang ulang dari dev
2026-12-16T21:30:00Z (log "lookback 900s" (*) — log runner tidak terjangkau dari VM-lab, diverifikasi tidak langsung lewat isi alert di R1–R3).
`git fetch origin && git log --oneline -1 origin/dev` 21:39:50Z: **ce37e73** (policy P6). Kode origin/dev identik dengan fase4 di luar uji/ dan laporan/
(bukti/R0-prasyarat.txt). Prasyarat 21:39:50Z: sensor aktif, fw-mode audit, tanpa dev-*, nfw-respon tanpa applied, Loki ready, 0 alert engine 20:44Z–21:39Z.
Poller latensi (uji/tools/poll-alert.sh) berjalan sejak 21:40:10Z -> bukti/R-poller.txt.

| ID | Uji | Status | Jam UTC | Bukti | Commit |
|---|---|---|---|---|---|
| R0 | Prasyarat | PASS | 21:39:49–21:39:50 | bukti/R0-prasyarat.txt | |
| R1 | Lima kartu (host sama dengan T2) | PASS: 7/7 TP, 0 FN, 0 FP, POL-06 4/4 sekunder, TN 1 (office3 health check); 13 alert, validator 13/13 | 21:40:10–21:56:16, harness 22:06:27 | bukti/R1a..R1e-*.txt, R1-alerts.jsonl, R1-harness.md, R1-harness-run.txt, R-poller.txt | |
| R2 | Beacon lambat 12 × 60 dtk office2 (ulang T3) | PASS: POL-02 TP pada koneksi ke-10 (ts 22:15:34Z, terlihat 22:15:54Z, deteksi 540 dtk); POL-06 2 alert (sama dengan T3); validator 3/3. T3 = FN | 22:06:34–22:17:34, harness 22:27:49 | bukti/R2-beacon-lambat.txt, R2-alerts.jsonl, R2-harness.md | |
| R3 | Isi alert | P2 PASS live ("(-)" -> "(SF)"); P4: p95 0.0 + baseline_windows 1008 = sesuai harapan (riwayat sejak 21:30Z, butuh ~8,5 jam), efek belum teramati live, temuan F3; dobel: 0 kunci+ts sama, bukti POL-06 tumpang tindih (F2); Loki limit: puncak 3890/5000 baris per 15 mnt | 21:58–22:19 | bukti/R3-isi-alert.txt, R3-pol01-baseline.txt, R3-loki-limit.txt | |
| R4 | Alert palsu sejak pemasangan | PASS: 21:30:00–22:31:12Z 16 alert, semuanya dari 8 tes R1/R2; harness 0 FN 0 FP, TN 1; validator 16/16. Lacak: office3 health check CV 0.0000 hanya ditahan allowlist (tanpa allowlist sim: 9 POL-02); dmz web_to_db 17 koneksi/jam (jeda 145–287 dtk), tidak pernah >=10 per 15 mnt -> risiko FP jam kerja P5/P6 BELUM teruji live. Sim kode dev = live (16 kunci sama) | 22:28–22:31 | bukti/R4-*.txt/jsonl/md | |
| R5 | Pemulihan | PASS: tanpa dev-*, 0 applied, audit, 0 TERTINGGAL, semua unit active; poller dihentikan | 22:31:20–22:31:22 | bukti/R5-pemulihan.txt | |

Catatan fase 4b:
- Temuan F1–F3 (PERUBAHAN.md): tidak diperbaiki di sistem (aturan uji ulang). Tidak ada FN baru, FP baru, alert dobel, atau error runner yang terlihat (log runner tidak terjangkau (*)).
- Rekomendasi: tetap ce37e73 untuk demo; amati jam kerja 17 Des (>= 01:00Z) sebelum demo; rollback bila FP POL-02 generator. Keputusan manusia.
- pytest 144 passed. Laporan: bab 4.11 (R1–R5), 5.1 status, 5.2 F1–F3, 6, 7, lampiran A/C/D; SS-28..35 + GRAFANA-08.
