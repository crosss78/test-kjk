# Screenshot Grafana: fase 4 dan uji ulang R1–R2

Sumber: dashboard "Network Flow Watch - SOC Dashboard" (uid `nfw-main-overview`), Grafana 13.4.0 di VM-mgmt, diambil 2026-12-16 ~22:52–22:55 UTC
dengan Playwright (Chromium, headless), service account Viewer, mode kiosk.
Semua waktu dalam **UTC**: browser `timezone_id=UTC` + parameter URL `timezone=utc`. Pengaturan zona waktu dashboard yang tersimpan
(Asia/Jakarta) tidak diubah dan tidak ada yang disimpan. WIB = UTC+7. Viewport 1600x1000 (panel tabel/log 1600x1400, GRAFANA-04 1600x1800).

| Nama file | ID | Rentang waktu (UTC) | Apa yang terlihat | Catatan |
|---|---|---|---|---|
| grafana-01-ringkasan-t2.png | GRAFANA-01 | 2026-12-16 19:40:00 – 20:10:00 | Total Flow Zeek 541, **Total Alert Final 13**, Alert Cocok TI 10, **Alert Tanpa Triage 0**; Who Talks to Whom, Top Talkers, tabel alert (8 baris pertama: beaconing 19:43:15, dns_smuggling 19:46:58 x2, new_device 19:53:53, night_upload 19:50:45, threat_intel…) | Tabel panel 7 hanya menampilkan 8 dari 13 baris karena tinggi panel; daftar lengkap ada di GRAFANA-03. Panel 8 terpotong di batas bawah. Angka 13 cocok dengan journal runner (19:42–19:59 = 1+1+4+2+1+4). |
| grafana-02-tanpa-triage.png | GRAFANA-02 | 2026-12-16 17:40:00 – 21:00:00 | Panel 4 "Alert Tanpa Triage (Wajib 0)" = **0** (hijau) | Rentang mulai 17:40Z (runner dengan triage per alert), jadi 16 alert lama tanpa triage dari runner sebelumnya tidak ikut. |
| grafana-03-tabel-alert.png | GRAFANA-03 | 2026-12-16 19:40:00 – 20:10:00 | Panel 7, 13 baris: beaconing (19:43:15), dns_smuggling x2 (19:46:58), new_device (19:53:53), night_upload (19:50:45), threat_intel x5 (19:41:45–19:58:33), zone_matrix x3 (19:58:31/33/35) | **Kolom triage tidak terlihat**: panel ini hanya menampilkan kolom `labels` (JSON label Loki, terpotong) dan `Time`. Ini bawaan konfigurasi panel (bagian Arfa), bukan kegagalan pengambilan gambar. Untuk isi triage, pakai GRAFANA-04. Baris POL-xx dikenali dari nama `detector`. |
| grafana-04-triage-pol01.png | GRAFANA-04 | 2026-12-16 19:50:00 – 19:52:00 | Panel 8, entri a-20261216-19cbd14a dibuka penuh ("show more" diklik, hanya tampilan): POL-01 night_upload, severity **high**, score 60, bytes_out 83900584, baseline_p95_bytes 0.0, baseline_windows 1008, ti.match true (203.0.113.66), triage `alert`/`sessions` (state=SF)/`host_log`/`decision` TP/`priority` P1/`recommended_action` | Di bawahnya terlihat sebagian alert POL-06 a-20261216-a9cb3def pada detik yang sama. |
| grafana-05-celah-zeek.png | GRAFANA-05 | 2026-12-16 20:15:00 – 20:40:00 | Panel 9, laju log per stream zeek/* | Celah terlihat sebagai **garis putus** (tanpa titik data), bukan turun ke 0, di sekitar 20:27:30–20:28:15. Garis juga menipis sejak ~20:26:30. Lalu pulih dan naik sekitar 20:31–20:36 (lalu lintas T5). Pembacaan jam dari sumbu grafik bersifat perkiraan (*). |
| grafana-06-jejak-respon.png | GRAFANA-06 | 2026-12-16 20:31:00 – 20:34:00 | Panel 12, **20 baris**: 5 per alert untuk blok_alur (a-…1caba44a, 20:31:23–31), blok_ip (a-…5b4e615a, 20:31:44–54), sinkhole (a-…5a0d38f1, 20:32:02), karantina (a-…6e79ddae, 20:32:48–53) | Kolom status (diusulkan/disetujui/dipasang/uji_ulang/dicabut) tidak terbaca: kolom `labels` terpotong sebelum field itu (konfigurasi panel, bagian Arfa). Yang terlihat hanya aksi, alert_id, `berlaku_sampai` (baris persetujuan), dan waktu. |
| grafana-07-who-talks.png | GRAFANA-07 | 2026-12-16 19:40:00 – 20:00:00 | Panel 5: 192.168.10.50 -> 203.0.113.66:80 (12 flow), 192.168.10.52 -> 203.0.113.66:80 (1), 192.168.10.51 -> 172.16.10.53:53 (122), 192.168.10.52 -> 172.16.10.53:53 (43), 172.16.10.53 -> 203.0.113.66:53 (210), 192.168.10.100 -> … (perangkat baru) | Sesuai harapan. |
| grafana-08-uji-ulang.png | GRAFANA-08 | 2026-12-16 21:38:00 – 22:30:00 | Total Flow 691, **Total Alert Final 16**, Alert Cocok TI 13, **Alert Tanpa Triage 0**; tabel: beaconing **22:15:34** (R2 office2) dan 21:42:01, dns_smuggling x2 21:44:59, new_device 21:52:15, night_upload 21:49:50, threat_intel 22:16:34/22:06:34 | Uji ulang R1–R2, runner ce37e73. 16 cocok dengan journal runner sejak 21:30:15Z. Baris POL-05 (zone_matrix, 21:56Z) dan threat_intel lainnya ada di bawah batas tinggi panel 7, sehingga tidak tampak di gambar. |

## Bukti teks runner
| File | Isi |
|---|---|
| runner-journal.txt | `journalctl -u nfw-runner --since "2026-12-16 17:00"`: start 17:40:24Z (PID 46447), alert T1/T2/T4/T5/T6, restart 21:30:15Z (PID 48101, "lookback 900s"), alert R1 21:40:46–21:56:48Z dan R2 22:06:49–22:16:50Z (total 16) |
| runner-status.txt | `active (running) since 2026-12-16 21:30:15 UTC`, `/opt/nfw/.venv/bin/python -u -m detect.runner` |
| runner-versi.txt | `git log --oneline -8` /opt/nfw: HEAD ce37e73 (P6), 9789999 (P5), d990230 (P4), 1889719 (P2), 518aa27 (P1/P3), f4cd75b, 546451c, e810459 |

Pemeriksaan: IP di file teks hanya 127.0.0.1, 172.16.x, 192.168.10.x, 203.0.113.x (TEST-NET-3, lab). Tidak ada IP publik VM.
Tidak ada token, "bearer", "authorization", atau password (grep). Semua PNG sudah dibuka: tidak ada token atau URL di gambar (mode kiosk).

`tes-login.png` sudah ada sebelum sesi ini (21:50), bukan bagian dari daftar.
