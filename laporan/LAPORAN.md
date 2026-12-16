# Laporan Akhir Final Project KJK — Network Flow Watch (Idea 7)

Kelompok 6 · Desember 2026 · repo `github.com/swiftiesbwery/Final-Project-KJK` (branch `dev`)

> Konvensi: jam ditulis dalam UTC dan WIB (UTC+7). Klaim hasil uji menunjuk ke file bukti di `uji/bukti/`.
> Klaim yang belum diverifikasi ditandai (*). Perbaikan selama pengujian fase 4 ditandai "menunggu persetujuan <pemilik>".

## 1. Pendahuluan

### 1.1 Latar belakang

Firewall yang hanya memeriksa port dan alamat tidak melihat pola: unggahan besar pada jam malam lewat port 443 yang diizinkan,
koneksi periodik ke server penyerang, data yang diselundupkan di nama domain, atau perangkat asing yang dicolok ke jaringan kantor.
Pola seperti ini terlihat di catatan flow (siapa bicara dengan siapa, kapan, berapa byte). Network Flow Watch (NFW) adalah sistem
pemantauan berbasis flow untuk jaringan kantor tiruan: sensor mencatat setiap flow, engine membandingkannya dengan policy dan
baseline, lalu setiap alert diperkaya threat intel dan diberi triage note.

### 1.2 Tujuan

1. Membangun lab jaringan kantor dengan zona office, DMZ, data, dan internet, serta sensor yang melihat semua flow antar-zona.
2. Mendeteksi empat kartu serangan Idea 7 (night upload, beaconing, DNS smuggling, perangkat baru) dari data flow.
3. Memberi setiap alert pengecekan threat intel dan triage note (syarat "a note per alert").
4. Menampilkan flow dan alert di dashboard pada zona manajemen.
5. Mengukur hasil deteksi: TP/FP/FN/TN per policy, waktu deteksi, dan perilaku saat sensor gagal.

### 1.3 Ruang lingkup: wajib vs pilihan desain

Tidak ada dokumen ketentuan dosen di repo. Yang diketahui dari dokumen proyek (*): Idea 7 meminta pemantauan berbasis flow dengan baseline,
4 kartu (night upload, beaconing, DNS smuggling, perangkat baru), threat intel, triage note untuk setiap alert, zona manajemen, dan dashboard.

| Bagian | Status |
|---|---|
| Lab berzona + sensor flow (Zeek) | wajib (*) |
| Baseline + deteksi 4 kartu (POL-01..POL-04) | wajib (*) |
| Threat intel (POL-06 dan pengayaan `ti`) | wajib (*) |
| Triage note per alert | wajib (*) |
| Zona manajemen (VM-mgmt) + dashboard Grafana | wajib (*) |
| POL-05 (matriks zona), POL-07 (kesehatan sensor) | pilihan desain / tambahan |
| Firewall zona mode audit/enforce di router lab | pilihan desain / tambahan |
| Lingkaran perbaikan firewall (`nfw-respon`) | pilihan desain / tambahan |
| Suricata, pcap ring, NetFlow, uji beban S4, replay pcap | pilihan desain / tambahan |

NFW adalah **IDS, bukan IPS**: sistem tidak pernah memblokir sendiri. Blokir hanya lewat `nfw-respon` setelah disetujui manusia.

### 1.4 Anggota dan peran

| Orang | Nama | NRP | Bagian |
|---|---|---|---|
| 1 | Muhamad Sabilil Haq (Sabil, koordinator) | 5027251041 | Fondasi: lab namespace, mirror, DNS/web/DB lab, systemd `nfw-lab`, firewall zona, detektor POL-04/05, lingkaran perbaikan `nfw-respon`, Alloy, runner sebagai service |
| 2 | Rheza Pramudita Adi Putra | 5027251090 | Sensor: Suricata, pcap ring, NetFlow, POL-07 `sensor_health`, replay pcap, uji beban S4 |
| 3 | Aura Syahzanani Al Mustofa | 5027251123 | Engine deteksi, baseline, POL-01/02/03, allowlist, risk scoring, `detect/runner.py`; pemilik repo |
| 4 | Nayarfa Syamahira Dyananta (Arfa) | 5027251046 | Threat intel + POL-06, triage note, dashboard Grafana |
| 5 | Az Zahra Fiddien Al Farabi (Azza) | 5027251021 | `policy.yaml`, generator trafik normal, 4 skrip kartu + `pol05_forbidden`, harness TP/FP/FN/TN |

Pengujian fase 4 dan penyusunan laporan ini dibantu Claude Code (lihat Lampiran D).

## 2. Arsitektur

### 2.1 Infrastruktur Azure

Dua VM Ubuntu Server 24.04 di region Australia East, satu virtual network `10.50.0.0/16`. Dari internet hanya SSH (port 22, login kunci) yang terbuka;
Grafana dan Loki tidak dibuka dan diakses lewat SSH tunnel. Loki tidak punya autentikasi, jadi port Loki di VM-mgmt dibatasi nftables (`nfw_mgmt`)
hanya untuk 10.50.0.4, 10.50.0.5, dan localhost.

| VM | Ukuran | Disk | IP privat | Peran |
|---|---|---|---|---|
| VM-lab | B2as_v2 (2 vCPU, 8 GB) | 64 GB | 10.50.0.4 | Lab jaringan (network namespace), router + firewall zona, NAT, sensor (Zeek, Suricata, pcap ring, NetFlow), Alloy |
| VM-mgmt | B2als_v2 (2 vCPU, 4 GB) | 32 GB | 10.50.0.5 | Zona manajemen: Loki, runner deteksi (engine + TI + triage), Grafana |

Keterbatasan yang diketahui: aturan SSH di NSG menerima sumber mana pun (risiko ditekan dengan login kunci saja).

### 2.2 Topologi lab

![Topologi lab v2](../docs/img/topologi-lab.png)

*Topologi lab v2: empat zona terhubung lewat router `rtr`; setiap paket yang masuk router disalin ke sensor sebelum firewall.*

| Host (namespace) | Zona | IP | Layanan |
|---|---|---|---|
| office, office2, office3 | office | 192.168.10.50 / .51 / .52 | klien kantor |
| dmz | dmz | 172.16.10.10 | web nginx (HTTP/HTTPS) |
| dns | dmz | 172.16.10.53 | resolver Unbound |
| data | data | 172.16.20.10 | PostgreSQL 16 |
| inet | internet | 203.0.113.66 | penyerang: web + DNS `*.evil.test` |
| ext | internet | 203.0.113.80 | internet sah: `www.test`, `update.test`, `backup.test`, `*.cdn.test` |

Seluruh lab ada di satu VM karena VNet Azure tidak menyediakan port mirroring maupun mode promiscuous; di dalam satu VM titik salin ke sensor
sepenuhnya bisa dikendalikan. NAT ada di namespace `edge` setelah router, sehingga sensor selalu melihat IP internal asli.

### 2.3 Alur data ujung ke ujung

```
 generator trafik normal + skrip kartu (VM-lab, namespace lab)
        │ trafik antar-zona
        ▼
 router rtr ── salinan ingress (nft dup, sebelum firewall) ──► sens0 (namespace sensor)
        │                                                        ├─ Zeek  → /var/log/zeek/current/*.log (JSON)
        │                                                        ├─ Suricata, pcap ring, NetFlow (bukti tambahan)
        ▼                                                        └─ sensor_health (POL-07) → health-alerts.jsonl
 firewall zona (audit/enforce)                                        │
                                                         Grafana Alloy (VM-lab)
                                                                      │ HTTP push, jaringan privat
                                                                      ▼
                                       Loki (VM-mgmt) {job="zeek"}, {job="nfw-health"}, {job="nfw-respon"}
                                                                      │ query tiap 30 dtk (lookback 5 menit)
                                                                      ▼
                         nfw-runner (VM-mgmt): engine POL-01..06 + POL-07 → TI → triage note
                                                                      │
                                                                      ▼
                                Loki {job="nfw-alert", source="engine"}
                                   │                     │                       │
                           dashboard Grafana     harness TP/FP/FN/TN     nfw-respon (VM-lab, persetujuan manusia)
```

### 2.4 Keputusan desain penting

| Keputusan | Alasan | Konsekuensi yang diketahui |
|---|---|---|
| Salinan paket diambil di **ingress** port router, **sebelum** firewall | setiap paket tercatat tepat sekali; percobaan yang diblok tetap jadi bukti | sensor melihat semua alur, termasuk yang kemudian dibuang |
| MAC host lab tetap (`02:00:00:<zona>:00:<oktet>`) | POL-04 mengenali perangkat dari MAC+zona; MAC acak membuat semua host "baru" setiap lab dibangun ulang | — |
| DNS dipusatkan di resolver DMZ | matriks zona melarang DNS langsung ke internet | Zeek mencatat dua sisi tiap query (klien→resolver, resolver→luar); alert POL-03 muncul dari kedua sisi |
| Satu sumber kebenaran `policy/zones.yaml` untuk firewall dan detektor POL-05 | firewall dan detektor tidak mungkin berbeda pendapat | matriks per zona, bukan per host |
| Waktu kejadian = field `ts` Zeek, bukan timestamp Loki | timestamp Loki = waktu masuk, terlambat detik–menit | alert disimpan di Loki dengan `ts` kejadian |
| Runner di VM-mgmt, polling Loki 30 dtk, lookback 5 menit | VM-lab fokus ke lab/sensor; Loki ada di VM-mgmt | jendela deteksi > 5 menit tidak terlihat utuh: beacon 60 dtk lolos (T3 FN); perbaikan P5 belum terpasang |
| IDS + lingkaran perbaikan dengan persetujuan manusia | menghindari blokir otomatis yang salah | serangan tetap berjalan sampai manusia menyetujui blokir |

## 3. Implementasi per komponen

Setiap subbab: fungsi, cara kerja, file utama, pemilik. Angka hasil uji komponen sebelum fase 4 diambil dari dokumen anggota
(sumber disebut); hasil uji fase 4 ada di bab 4.

### 3.1 Lab dan firewall zona — Sabil

- **Fungsi:** jaringan kantor tiruan 4 zona (8 host) di network namespace VM-lab, router `rtr` dengan firewall antar-zona, NAT di `edge`, DNS, web, dan database sungguhan.
- **Cara kerja:** tiap host = namespace yang tersambung pasangan veth ke bridge per zona di `rtr`. Salinan setiap paket ingress dikirim ke `sens0` (`nft dup`) sebelum firewall; offload veth dimatikan agar salinan tidak berisi checksum salah atau frame > MTU. Firewall dibangkitkan dari `policy/zones.yaml#allowed_flows` oleh `gen-rtr-fw.py` (13 aturan accept) dan dipasang atomik oleh `fw-apply.sh`; mode `audit` hanya menghitung pelanggaran, mode `enforce` membuangnya (dipilih lewat `/etc/nfw/fw-mode`). Lab berjalan sebagai `nfw-lab.service`; 13 service di dalam lab memakai drop-in `nfw-lab.conf` (`PartOf=nfw-lab`) supaya tidak tertinggal di namespace lama; `cek-namespace.sh` memeriksanya. `plug-device.sh`/`unplug-device.sh` mencolok perangkat baru (IP .100–.199, MAC acak) untuk kartu New device.
- **File:** `lab/lab-up.sh`, `lab/lab-down.sh`, `lab/fw/gen-rtr-fw.py`, `lab/fw/fw-apply.sh`, `lab/systemd/`, `lab/lab-test.sh`, `lab/cek-namespace.sh`, `docs/lab.md`, `docs/firewall.md`.
- **Uji fondasi:** `lab-test.sh` 5 tes (transfer dihitung sekali, IP internal terlihat walau NAT, paket diblok tetap terekam, 0 checksum salah, MAC asli terlihat); di fase 4 lolos lagi (bukti `uji/bukti/T0-prasyarat.txt`).

### 3.2 Sensor: Zeek, Suricata, pcap ring, NetFlow — Sabil (Zeek), Rheza (lainnya)

- **Zeek 8.0.12** (`sensor/zeek/nfw.zeek`, `zeek-sensor.service`): log JSON di `/var/log/zeek/current`, mencatat MAC pengirim/penerima (`orig_l2_addr` dipakai POL-04), capture loss, rotasi per jam ke `/var/log/zeek/archive` (7 hari). `tunggu-alloy.sh` dan `simpan-sisa-log.sh` mencegah baris terpotong/hilang saat reboot dan restart.
- **Suricata 7.0.3** (`sensor/suricata/nfw.rules`, 7 rule lab: SSH brute force, SSH DMZ→office, TCP/UDP/ICMP data→internet, IP penyerang lab, query DNS sangat panjang) menulis `eve.json`. Alert Suricata belum dikirim ke Loki/dashboard (keputusan terbuka di dokumen kelompok); triage menulis "Suricata: belum ada korelasi signature".
- **pcap ring** (`tcpdump -C 100 -W 250`, maks 25 GB) merekam paket penuh untuk bukti dan replay.
- **NetFlow** (`fprobe` → `nfcapd`, ringkasan JSONL per menit) sebagai data statistik; tidak dipakai engine (tumpang tindih dengan conn.log).
- **Uji beban S4 (Rheza, 15 Des 04:04–04:34 UTC):** 30 menit ~16 Mbps + 1 query DNS/dtk, semua sensor aktif: RAM puncak 992 MB, CPU load 0,50, capture loss Zeek 0,000%, drop Suricata 0/1.372.497 paket (sumber `sensor/S4-RESULTS.md`, tidak diulang di fase 4).
- **Replay** (`replay/replay_pcap.py`): pcap digeser waktunya (`editcap -t`), diproses `zeek -r` di folder terpisah, dikirim ke Loki dengan `source="replay"`. Tidak diuji di fase 4.

### 3.3 Pipeline: Alloy dan Loki — Sabil

- **Fungsi:** membawa log dari VM-lab ke penyimpanan di VM-mgmt.
- **Cara kerja:** Grafana Alloy membaca `/var/log/zeek/current/*.log` (label `job="zeek"`, `log=<nama file>`; telemetry/loaded_scripts/packet_filter dibuang), `respon.jsonl` (`job="nfw-respon"`), dan `health-alerts.jsonl` (`job="nfw-health"`), lalu push ke Loki 10.50.0.5:3100 lewat jaringan privat. Loki menyimpan 30 hari. Timestamp Loki = waktu masuk; semua konsumen memakai `ts` Zeek.
- **File:** `pipeline/alloy-config.alloy`, `pipeline/loki-config.yml`, `pipeline/mgmt-firewall.nft`, `docs/pipeline.md`.
- **Uji sebelum fase 4 (bahan Sabil):** rotasi 44/44 baris, restart Zeek 17/17, kondisi reboot 5/5 + 5/5, 0 baris rusak.

### 3.4 Policy dan zona — Azza

- `policy/policy.yaml`: POL-01..POL-07 dengan ambang (semua `status: provisional`), anti-banjir (`aggregate_window` 5m, `cooldown` 10m), dan allowlist 3 entri yang masing-masing wajib punya `reason` (backup harian data→backup.test untuk POL-01; health check office3 ke web dan ke resolver untuk POL-02).
- `policy/zones.yaml`: subnet → zona, bobot sensitivitas (data 3, dmz 2, office 1, internet 0), dan matriks `allowed_flows` (13 alur) yang dipakai firewall dan POL-05.
- `policy/devices.yaml`: 6 perangkat sah (MAC + zona) untuk POL-04.

### 3.5 Engine deteksi dan POL-01..POL-05 — Aura (engine, POL-01/02/03), Sabil (POL-04/05)

- **Engine** (`detect/engine.py`, `detect/app.py`): menerima record Zeek dari sumber (`LokiSource` atau `FileSource`), mengurutkan menurut `ts`, menjalankan semua detektor, membuang alert yang ada di allowlist, lalu `FloodFilter` (agregasi 5 menit + cooldown 10 menit per policy+src+dst, dihitung dari `ts` kejadian; state disimpan ke file).
- **Skor risiko:** komponen anomali (maks ~50) + sensitivitas zona tertinggi × 10.

| Policy | Kartu | Logika | Ambang (policy.yaml) |
|---|---|---|---|
| POL-01 | night upload | byte keluar host→internet per window 10 menit, dibanding p95 baseline host 7 hari; severity high di 22:00–05:00 WIB | > 50 MB dan > 10× p95 |
| POL-02 | beaconing | koneksi ke (dst, port, proto) yang sama dalam 15 menit, interval teratur | ≥ 10 koneksi, interval 5 dtk–10 mnt, CV ≤ 0,2 |
| POL-03 | DNS smuggling | label subdomain panjang dan berentropi tinggi per (host, resolver, domain) per 5 menit | label ≥ 40 karakter & entropi ≥ 3,5, plus > 100 query atau TXT > 50% |
| POL-04 | perangkat baru | pasangan (MAC pengirim, zona) yang tidak ada di `devices.yaml`, dilaporkan sekali (state file) | — |
| POL-05 | (tambahan) matriks zona | alur antar-zona di luar `allowed_flows`; tersambung = high, tidak tersambung (S0/REJ) = medium | — |

- **File:** `detect/detectors/*.py`, `detect/config.py`, `detect/flood.py`, `tests/test_*.py`.

### 3.6 Threat intel dan POL-06 — Arfa

- `intel/feed.py`: feed lokal lab (`intel/local_feed.txt`: 203.0.113.66; `intel/local_domains.txt`: evil.test) + Feodo Tracker (abuse.ch) dengan cache 6 jam.
- `intel/detector.py` (POL-06): conn.log dicocokkan dengan IP tujuan/sumber, dns.log dengan `query`, ssl.log dengan SNI; dikelompokkan per (src, dst, feed, indikator). `intel/lookup.py` memperkaya setiap alert dengan field `ti` dan mencegah IP privat/lab bocor sebagai indikator.

### 3.7 Kesehatan sensor POL-07 — Rheza

- `sensor/health/sensor_health.py` (timer 1 menit di VM-lab): memeriksa 5 service sensor (+ Alloy) dan namespace-nya, jeda log Zeek (`max_log_gap` 5 menit), capture loss Zeek dan drop Suricata (> 1%), disk (> 80%). Alert ditulis ke `/var/log/nfw/health-alerts.jsonl` sesuai skema, dikirim Alloy sebagai `job="nfw-health"`, lalu runner memberinya TI + triage. Cooldown POL-07 per komponen.
- Rencana uji kondisi gagal: `sensor/health/TEST-PLAN.md` (dijalankan di T4).

### 3.8 Triage note — Arfa

- `triage/generator.py`: `enrich_and_triage()` = pengayaan TI lalu triage 4 langkah Week 14: **alert** (ringkasan + korelasi Suricata), **sessions** (session Zeek yang cocok: jumlah, byte, conn_state), **host_log** (log host yang perlu dicek; agen log host belum ada di lab), **decision** (TP / perlu dicek / FP) + **priority** (P1–P4 dari severity, naik satu tingkat bila TI cocok atau zona data high ≥ 80), dan **recommended_action** per policy.
- Validator kontrak: `tools/validate_alerts.py --final` mewajibkan field `triage` terisi.

### 3.9 Runner — Aura (kode), Sabil (service)

- `detect/runner.py` sebagai `nfw-runner.service` (user `nfw`, `/opt/nfw` di VM-mgmt, commit 546451c): tiap 30 dtk membaca `{job="zeek"}` 5 menit terakhir dan `{job="nfw-health"}` 1 jam terakhir, menjalankan engine, memanggil `enrich_and_triage` untuk setiap alert, lalu menulis ke Loki `{job="nfw-alert", source="engine"}` dengan timestamp = `ts` kejadian. Alert yang gagal terkirim disimpan di antrean file. Bila TI gagal, triage tetap dibuat (`triage_alert`).
- File: `detect/runner.py`, `pipeline/nfw-runner.service`.

### 3.10 Dashboard — Arfa

- `dashboard/dashboards/nfw-overview.json` (Grafana di VM-mgmt, datasource Loki), 14 panel, antara lain: Total Flow Zeek, Total Alert Final, Alert Cocok TI, **Alert Tanpa Triage (wajib 0)**, Who Talks to Whom, Top Talkers, tabel Alerts + TI + Triage + Status Perbaikan, detail 4 langkah triage, laju log Zeek (POL-07), jejak `nfw-respon`, Top DNS, Top TLS SNI. Panel 11 (traceability) masih placeholder.

### 3.11 Generator trafik normal dan kartu serangan — Azza

- `scenarios/normal/generator.sh` (`nfw-generator.service`): aktivitas kantor wajar terus-menerus — web internal/eksternal, CDN, web→DB, cek update tiap ~1 jam — dengan pola jam kerja 07:00–18:00 WIB (sibuk, jeda acak 20–90 dtk) dan luar jam kerja (jarang). Ditambah **lookalike** yang sengaja mirip serangan: backup 80 MB 01:30 WIB (mirip POL-01), health check tepat 30 dtk dari office3 (mirip POL-02), nama CDN acak 32 hex (mirip POL-03). Setiap aktivitas dicatat di `/var/log/nfw-generator/activity.jsonl` (kunci jawaban lookalike).
- Kartu (`scenarios/*.sh`, pengaman `lib.sh`: hanya namespace lab dan IP lab): `beaconing.sh`, `dns_smuggling.sh`, `night_upload.sh`, `new_device.sh` (colok, catat IP/MAC, cabut otomatis), `pol05_forbidden.sh` (3 alur terlarang). Setiap tes menulis start/end ke `/var/log/nfw-scenarios/runs.jsonl` (kunci jawaban serangan).

### 3.12 Harness TP/FP/FN/TN — Azza

- `tests/harness.py` mencocokkan run log kartu dan catatan generator dengan ekspor alert: TP (alert POL yang benar dari host yang benar dalam batas waktu), FN, FP (alert tanpa tes penyebab, atau lookalike yang berbunyi), TN (lookalike yang diam); juga waktu deteksi dan cek triage + validator. Di fase 4 harness diperluas (opsi `--until`, pencocokan tujuan, deteksi sekunder POL-06; bab 5, menunggu persetujuan Azza).

### 3.13 Lingkaran perbaikan firewall — Sabil (pilihan desain)

- `response/nfw_respon.py` (`nfw-respon` di VM-lab): alert ter-triage → **usul** tindakan paling sempit → **setujui** (manusia, dengan nama dan durasi) → terpasang → **uji** ulang → **cabut** atau kedaluwarsa otomatis (timer `nfw-respon-kedaluwarsa`).

| Policy | Tindakan | Tempat |
|---|---|---|
| POL-01/02/06 | `blok_ip` (IP luar, dua arah) | set nftables `inet nfw_respon blok_ip` di `rtr` |
| POL-05 | `blok_alur` (src → dst:port/proto) | set `blok_alur` di `rtr` |
| POL-03 | `sinkhole` (NXDOMAIN) | `/etc/unbound/nfw-sinkhole.conf` di resolver DMZ |
| POL-04 | `karantina` (MAC dibuang) | set `bridge nfw_respon karantina_mac` di `rtr` |

- Pengaman: alert tanpa triage ditolak, triage FP diarahkan ke allowlist; IP yang memutus seluruh lab (edge, link rtr–edge, resolver) tidak bisa diblok; semua perubahan status tercatat di `respon.jsonl` → Loki `{job="nfw-respon"}`. Set nftables memakai timeout sehingga blokir hilang sendiri. File: `response/nfw_respon.py`, `docs/respon.md`.

## 4. Pengujian

### 4.1 Metodologi

- **Lingkungan:** sistem yang berjalan pada 16–17 Des 2026; VM-lab (lab, sensor, Alloy, generator) dan VM-mgmt (Loki, `nfw-runner` commit 546451c).
  Uji dijalankan dari clone `~/fpk-uji` (branch lokal `fase4` dari `dev` f4cd75b) di VM-lab. Seluruh uji berjalan **di luar jam kerja WIB**
  (00:40–±05:00 WIB, 17 Des), yaitu jam malam POL-01; generator berada di mode "jarang".
- **Kunci jawaban:** serangan = run log skrip kartu (`/var/log/nfw-scenarios/runs.jsonl`); aktivitas sah mirip serangan = catatan generator
  (`/var/log/nfw-generator/activity.jsonl`, `kind=lookalike`).
- **Jawaban:** ekspor alert asli dari Loki `{job="nfw-alert",source="engine"}` (`uji/tools/ekspor-alert.sh`).
- **Penghitungan (harness `tests/harness.py`):** TP = alert POL yang diharapkan dari host (dan, setelah perbaikan P3, tujuan) yang benar dalam batas
  waktu (POL-01 15 mnt, POL-02/03 10 mnt, POL-04/05 5 mnt setelah tes); FN = tidak ada alert; FP = alert tanpa tes penyebab atau lookalike yang berbunyi;
  TN = kelompok lookalike (POL, host) yang tidak memicu alert. Kartu yang menyentuh indikator TI lab juga mengharapkan POL-06 (P3).
- **Waktu deteksi** yang dilaporkan harness = `ts` alert − mulai tes, yaitu berapa lama serangan berjalan sampai pola memenuhi kriteria.
  Ini **bukan** latensi pipeline. Latensi pipeline (alert terlihat di Loki − `ts` kejadian) diukur terpisah dengan poller Loki tiap 5 dtk (`uji/tools/poll-alert.sh`, T3).
- **Uji ulang perbaikan engine/triage:** offline dengan `uji/tools/sim_runner.py`, yang meniru runner (polling 30 dtk, lookback 5 menit menurut waktu masuk
  ≈ `ts` + `duration` + 2 dtk) memakai `FileSource` atas log Zeek di disk. Validasi: pada 16 Des 17:40–19:40Z simulasi (kode 546451c) menghasilkan **5 alert yang sama persis**
  (policy, src, dst, `ts`) dengan runner asli (`uji/bukti/SIM-validasi.txt`). Perbaikan engine **tidak dipasang** ke VM-mgmt.
- **Bukti mentah:** `uji/bukti/<ID>-*.txt` berisi perintah persis, output persis, dan jam UTC.
- **Fase 4b (uji ulang R1–R5, subbab 4.11):** setelah perbaikan P1–P6 masuk `origin/dev` (518aa27..ce37e73) dan `nfw-runner` dipasang ulang dari `dev`
  pada 21:30:00 UTC 16 Des (04:30 WIB 17 Des), kartu T2 dan T3 diulang **live** dengan cara, host, dan alat yang sama. Uji T0–T7 di atas tetap berlaku untuk
  runner lama 546451c.

### 4.2 T0 — Prasyarat

Semua unit aktif (`nfw-lab` dan 13 Wants-nya, `alloy`, `sensor-health.timer`, `nfw-generator`, `nfw-respon-kedaluwarsa.timer`), `cek-namespace.sh` tanpa
`TERTINGGAL`, `lab-test.sh` 5/5 PASS (18:48:21–18:48:30 UTC / 01:48 WIB), 46 baris `{job="zeek"}` dalam 2 menit terakhir, alert engine ada sejak
17:40Z, `fw-mode` = `audit`, 15 paket ditahan (`apt-mark showhold`). Bukti: `uji/bukti/T0-prasyarat.txt`. **Hasil: PASS.**

Catatan: lab-test.sh sendiri membuat trafik terlarang (office→dmz:9000, data→203.0.113.66:9001, dmz→office:22) dan engine membunyikan 4 alert yang
benar untuknya (POL-05 ×3, POL-06 ×1) — dibahas di T1.

![SS-01: Prasyarat — semua unit aktif dan tidak ada proses tertinggal](img/ss-01-t0-unit-namespace.png)
*SS-01: Prasyarat — semua unit aktif dan tidak ada proses tertinggal.*

![SS-02: lab-test.sh 5 PASS](img/ss-02-t0-lab-test.png)
*SS-02: lab-test.sh 5 PASS.*

### 4.3 T1 — Alert palsu dari trafik normal

**Tujuan:** mengukur FP pada trafik normal + lookalike generator tanpa memicu apa pun. **Jendela live:** 17:40–19:40 UTC (00:40–02:40 WIB), 2 jam.

| Hasil | Jumlah | Rincian |
|---|---|---|
| Alert engine di jendela | 5 | semuanya dari uji manual (bukan trafik normal) |
| FP dari trafik normal | **0** | termasuk POL-04 = 0 dan POL-05 = 0 |
| Lookalike POL-01 (backup 80 MB data→backup.test 18:30:02Z / 01:30 WIB) | 1 kejadian | **TN** |
| Lookalike POL-02 (health check office3 tiap 30 dtk) | 240 kejadian | **TN** |
| Alert tanpa triage | 0 | `validate_alerts.py --final`: 5/5 lolos |

Bukti: `uji/bukti/T1-fp-normal.txt`, `T1-harness.md`, `T1-alerts.jsonl`, `T1-analisis.md`.

**Analisis.** Harness menghitung kelima alert sebagai "FP tanpa tes penyebab" karena uji manualnya tidak menulis run log. Setelah dicocokkan dengan conn.log:
POL-05 17:44:35Z = uji manual office→DB (sudah diketahui), empat alert 18:48:23–26Z = trafik lab-test.sh saat T0. Alert dmz→office:22 ber-severity medium karena
koneksinya S0 (diblok tabel `labtest`), sesuai desain POL-05.

Kedua TN lookalike berasal dari **allowlist** di `policy.yaml`, bukan dari detektor yang buta: simulasi offline jam yang sama dengan allowlist dikosongkan
menghasilkan POL-01 high untuk backup 18:30:02Z dan POL-02 untuk health check setiap ~10 menit (`uji/bukti/T1-sim-tanpa-allowlist.jsonl`).

**Keterbatasan T1 live dan uji tambahan T1b.** Jendela live seluruhnya di luar jam kerja WIB, sehingga lookalike POL-03 (nama CDN panjang) tidak berjalan dan
`web_to_db` hanya tiap 120–300 dtk. Karena itu ditambahkan **T1b (offline)**: simulasi runner atas data jam kerja 16 Des 00:00–09:30 UTC (07:00–16:30 WIB),
jendela yang bersih dari tes kartu. Hasil: **2 FP POL-02** pada 03:32:36Z (10:32 WIB), dmz 172.16.10.10 → resolver 172.16.10.53:53/udp dan → DB 172.16.20.10:5432/tcp,
10 koneksi, CV interval 0,177 (< 0,2). Sumbernya `web_to_db` generator (jeda acak 10–60 dtk; tiap query DB didahului DNS "db"): 10 interval acak kebetulan
cukup teratur. Lookalike POL-03 di T1b: 0 alert. Bukti: `uji/bukti/T1b-offline-siang.txt`, `T1b-sim-alerts.jsonl`. FP ini dibahas lagi di T3 (lookback).

**Hasil T1: PASS** untuk jendela live (0 FP); T1b menemukan 2 FP POL-02 di jam kerja (offline).

![SS-03: T1 — harness jendela pasif 2 jam](img/ss-03-t1-harness.png)
*SS-03: T1 — harness jendela pasif 2 jam.*

![SS-04: T1 — kelima alert berasal dari uji manual (conn.log)](img/ss-04-t1-asal-alert.png)
*SS-04: T1 — kelima alert berasal dari uji manual (conn.log).*

![SS-05: T1 — lookalike TN karena allowlist (simulasi tanpa allowlist)](img/ss-05-t1-tanpa-allowlist.png)
*SS-05: T1 — lookalike TN karena allowlist (simulasi tanpa allowlist).*

![SS-06: T1b — 2 FP POL-02 pada data jam kerja (offline)](img/ss-06-t1b-fp-pol02.png)
*SS-06: T1b — 2 FP POL-02 pada data jam kerja (offline).*

### 4.4 T2 — Kartu serangan

Lima kartu dijalankan satu per satu dari host berbeda, jeda ≥ 3 menit, semuanya pada jam malam WIB, firewall mode audit. Ekspor + harness 20:08:44 UTC
(10 menit setelah kartu terakhir; semua alert yang diharapkan sudah muncul). Bukti: `uji/bukti/T2a-beaconing.txt` … `T2e-pol05-forbidden.txt`,
`T2-alerts.jsonl`, `T2-harness.md` (setelah perbaikan harness P3) dan `T2-harness-awal.md` (sebelum).

| Kartu | Mulai (UTC / WIB) | Host | Alert utama | Severity | Waktu deteksi* | Batas atas latensi** |
|---|---|---|---|---|---|---|
| a. beaconing (12 × 10 dtk → 203.0.113.66:80) | 19:41:45 / 02:41:45 | office | POL-02 TP (19:43:15Z, 10 koneksi, CV 0,00013) | high | 90 dtk | ≤ 99 dtk |
| b. DNS smuggling (120 query, 75% TXT, evil.test) | 19:46:38 / 02:46:38 | office2 | POL-03 TP (19:46:58Z, 39 query, TXT 76,9%) | high | 20 dtk | ≤ 127 dtk |
| c. night upload (80 MB → 203.0.113.66) | 19:50:45 / 02:50:45 | office3 | POL-01 TP (83.900.584 byte) | **high** (jam malam) | 0 dtk | ≤ 75 dtk |
| d. new device (colok 90 dtk, cabut otomatis) | 19:53:52 / 02:53:52 | dev195352 (192.168.10.100, MAC 02:bb:dc:f7:8f:e6) | POL-04 TP | medium | 1 dtk | ≤ 93 dtk |
| e. pol05 a office→DB:5432 | 19:58:31 / 02:58:31 | office | POL-05 TP (SF) | high | 0 dtk | ≤ 69 dtk |
| e. pol05 b office→203.0.113.66:53/udp | 19:58:33 | office | POL-05 TP (SF) | high | 0 dtk | ≤ 69 dtk |
| e. pol05 c data→203.0.113.80:80 | 19:58:35 | data | POL-05 TP (SF) | high | 0 dtk | ≤ 69 dtk |

\* `ts` alert − mulai tes (harness). \** selisih `ts` alert dengan saat ekspor manual pertama yang sudah memuat alert itu; hanya batas atas, latensi sebenarnya diukur dengan poller di T3–T4 (11–30 dtk).

Matriks T2 (harness setelah P3):

| Policy | TP | FN | FP | TN |
|---|---|---|---|---|
| POL-01 | 1 | 0 | 0 | 0 |
| POL-02 | 1 | 0 | 0 | 1 (health check office3) |
| POL-03 | 1 | 0 | 0 | 0 |
| POL-04 | 1 | 0 | 0 | 0 |
| POL-05 | 3 | 0 | 0 | 0 |
| POL-06 (sekunder) | 4 | 0 | 0 | 0 |

13 alert, 0 tanpa triage, `validate_alerts.py --final` 13/13 lolos.

**Analisis.**
- Kartu DNS memunculkan dua alert POL-03: klien office2→resolver dan resolver→DNS penyerang (dua sisi query yang dicatat Zeek). Harness menganggap sisi
  resolver bagian dari tes yang sama. POL-03 terpenuhi lewat rasio TXT (> 50%) setelah 39 query, sebelum syarat volume (> 100 query) tercapai.
- **POL-06 ikut berbunyi** di 4 kartu (5 alert) karena kartu memakai 203.0.113.66 dan evil.test, yang memang ada di feed TI lab. Ini perilaku engine yang benar.
  Harness awal menghitungnya FP dan juga salah mencocokkan tes POL-05 b dengan alert tes a (deteksi −2 dtk) karena tidak memeriksa tujuan. Keduanya
  kesalahan harness, diperbaiki (P3, bab 5): sebelum 5 FP, sesudah 0 FP dan POL-06 4 TP sekunder, pada file alert yang sama.
- POL-01: alert asli berisi `baseline_p95_bytes: 0.0`. Dilacak: baseline 7 hari tidak pernah terisi di runner live (P4, bab 5). Kartu tetap terdeteksi karena 80 MB
  > 50 MB minimum.
- Triage POL-05 menulis "Cek conn_state firewall (-)" karena membaca field yang tidak ditulis detektor (P2, bab 5).

**Hasil T2: PASS** — kelima kartu TP dengan policy yang benar, severity night upload high pada jam malam, semua alert ber-triage.

![SS-07: T2a — kartu beaconing](img/ss-07-t2a-beaconing.png)
*SS-07: T2a — kartu beaconing.*

![SS-08: T2b — kartu DNS smuggling](img/ss-08-t2b-dns.png)
*SS-08: T2b — kartu DNS smuggling.*

![SS-09: T2c — night upload severity high di jam malam](img/ss-09-t2c-night-upload.png)
*SS-09: T2c — night upload severity high di jam malam.*

![SS-10: T2d — perangkat baru dicolok lalu dicabut otomatis](img/ss-10-t2d-new-device.png)
*SS-10: T2d — perangkat baru dicolok lalu dicabut otomatis.*

![SS-11: T2e — tiga alur terlarang (mode audit)](img/ss-11-t2e-pol05.png)
*SS-11: T2e — tiga alur terlarang (mode audit).*

![SS-12: T2 — harness sebelum dan sesudah perbaikan P3](img/ss-12-t2-harness.png)
*SS-12: T2 — harness sebelum dan sesudah perbaikan P3.*

![GRAFANA-01: Ringkasan dashboard saat kartu T2](img/grafana-01-ringkasan-t2.png)
*GRAFANA-01: Ringkasan dashboard saat kartu T2 (diambil di VM-mgmt).*

![GRAFANA-03: Tabel alert + TI + triage](img/grafana-03-tabel-alert.png)
*GRAFANA-03: Tabel alert + TI + triage (diambil di VM-mgmt).*

![GRAFANA-04: Detail 4 langkah triage night upload](img/grafana-04-triage-pol01.png)
*GRAFANA-04: Detail 4 langkah triage night upload (diambil di VM-mgmt).*

![GRAFANA-07: Siapa bicara dengan siapa selama kartu](img/grafana-07-who-talks.png)
*GRAFANA-07: Siapa bicara dengan siapa selama kartu (diambil di VM-mgmt).*

### 4.5 T3 — Batas jendela deteksi (beacon lambat)

**Hipotesis:** runner membaca 5 menit log terakhir, sedangkan POL-02 butuh ≥ 10 koneksi dalam 15 menit; beacon lambat tidak pernah terlihat utuh.
**Uji:** `beaconing.sh --host office2 --interval 60 --count 12`, 20:10:07–20:21:07 UTC (03:10–03:21 WIB). Poller Loki tiap 5 dtk mencatat setiap alert yang muncul.

| | Kartu bawaan T2a (interval 10 dtk) | Beacon lambat T3 (interval 60 dtk) |
|---|---|---|
| Koneksi tercatat Zeek | 12 SF | 12 SF, interval 60,012–60,018 dtk (`T3-zeek-beacon.jsonl`) |
| Koneksi dalam lookback 5 menit | 12 (semua) | maksimal 5–6 |
| POL-02 runner live (546451c) | **TP** 19:43:15Z | **FN** (harness 20:31:16Z, `T3-harness.md`) |
| POL-06 (TI) | 1 alert | 2 alert (20:10:07Z dan 20:20:07Z, setelah cooldown 10 menit), latensi 25 dan 28 dtk (`T3-poller.txt`) |
| Simulasi offline, kode 546451c, lookback 300 | — | 0 POL-02, 2 POL-06 — sama dengan live (`T3-sim-546451c-lookback300.jsonl`) |
| Simulasi offline, perbaikan P5 (lookback dari policy = 900) | — | **POL-02 20:19:07Z** (koneksi ke-10, dilaporkan polling 20:19:30Z) (`T3-sim-fase4-lookback-policy.jsonl`) |

Dua alert POL-07 di jendela harness T3 (20:25:06Z dan 20:27:25Z) berasal dari T4 skenario 1–2, yang dijalankan setelah kartu T3 selesai.

**Analisis.** Hipotesis terbukti: dengan interval 60 dtk hanya 5–6 koneksi ada di jendela 5 menit, jadi syarat ≥ 10 koneksi tidak pernah terpenuhi.
Batas praktis runner sekarang: beacon dengan interval di atas ±30 dtk tidak terdeteksi POL-02 (pada beacon ke IP yang ada di feed TI, POL-06 tetap berbunyi).
Batas yang sama membatasi POL-01 (window 10 menit). Perbaikan P5 (bab 5) menyamakan lookback runner dengan jendela terpanjang di policy; diuji ulang offline,
**belum terpasang**. Efek samping lookback 900 pada 3 hari data: 2 FP POL-02 siang hilang, tetapi 3 FP POL-02 lain muncul (office→resolver, jeda acak generator),
yang kemudian ditangani usulan penyetelan ambang P6.

**Hasil T3: GAGAL pada sistem yang berjalan (FN), DIPERBAIKI offline** (P5, menunggu persetujuan Aura).

![SS-15: T3 — beacon lambat 60 dtk: 12 koneksi tercatat, tidak ada POL-02 live](img/ss-15-t3-live.png)
*SS-15: T3 — beacon lambat 60 dtk: 12 koneksi tercatat, tidak ada POL-02 live.*

![SS-16: T3 — simulasi offline: lookback 300 vs lookback dari policy (900)](img/ss-16-t3-offline.png)
*SS-16: T3 — simulasi offline: lookback 300 vs lookback dari policy (900).*

![SS-21: T4 — latensi alert sampai nfw-alert (poller)](img/ss-21-poller.png)
*SS-21: T4 — latensi alert sampai nfw-alert (poller).*

### 4.6 T4 — POL-07 dalam kondisi gagal

Mengikuti `sensor/health/TEST-PLAN.md` (Rheza), satu skenario per waktu, pemulihan otomatis di akhir skrip (`uji/tools/t4-skenario.sh`).

| Skenario | Service dimatikan (UTC / WIB) | Alert di health-alerts.jsonl | Terlihat di `nfw-alert` | Triage | Pemulihan |
|---|---|---|---|---|---|
| 1. Suricata mati | 20:24:48 / 03:24:48 | 20:25:06Z, critical, `suricata-sensor`, `service_down` (18 dtk) | 20:25:36Z (latensi 30 dtk) | TP / P1 | `active`, `ok: true`, 0 TERTINGGAL |
| 2. Zeek mati | 20:26:30 / 03:26:30 | 20:27:25Z, critical, `zeek-sensor`, `service_down` (55 dtk) | 20:27:36Z (latensi 11 dtk) | TP / P1 | `active` 20:27:59Z, Zeek di namespace `sensor`, log baru 20:28:09Z, `ok: true` |
| 3. Ambang (unit test) | — | 5/5 tes, sampel 1/1 lolos | — | — | — |
| 4. Alloy mati | LEWATI | — | — | — | — |

Bukti: `uji/bukti/T4-s1-suricata.txt`, `T4-s2-zeek.txt`, `T4-s3-ambang.txt`; latensi dari poller `uji/bukti/T3-poller.txt` (berjalan 20:10–20:40Z).

**Kompensasi celah buta (skenario 2):** selama Zeek mati, `pcap-ring` tetap `active` dan merekam koneksi uji office→web 20:26:30.168 UTC (`tcpdump -r` file ring
terbaru, bukti `T4-s2-zeek.txt`). Selama ±85 dtk Zeek mati (ditambah ±3 dtk buta setelah menyala) tidak ada baris conn.log; isi celah hanya ada di pcap.
Waktu sampai alert ditentukan timer `sensor-health` (tiap 1 menit): 18 dan 55 dtk.

**Skenario 3 — ambang capture loss / drop / disk (uji terkendali).** `tests/test_sensor_health.py` 5/5 OK (policy.yaml terbaca, bentuk alert POL-07,
parse durasi, alert drop Suricata > 1%, alert capture loss Zeek > 1%) dan sampel `samples/health/pol07-sample.jsonl` 1/1 lolos validator
(20:15:07 UTC; bukti `uji/bukti/T4-s3-ambang.txt`). Catatan: TEST-PLAN juga menyebut ambang disk > 80% dan salah namespace, tetapi tidak ada unit test
untuk keduanya; keduanya **tidak teruji** di fase 4 (*).

**Skenario 4 — Alloy berhenti: LEWATI** (keputusan Sabil). Insiden nyata 16 Des 16:42:31 UTC (23:42 WIB) sudah membuktikan jalur ini ujung ke ujung:
alert POL-07 "Service pipeline alloy tidak aktif (state=deactivating)", triage TP/P1 (fakta terverifikasi sebelum fase 4, CLAUDE.md; baris aslinya masih ada
di `/var/log/nfw/health-alerts.jsonl`, terlihat di `uji/bukti/T4-s1-suricata.txt`). Menghentikan Alloy lagi hanya menambah jeda pipeline.

![SS-19: T4 — Suricata dimatikan: alert POL-07 dan triage](img/ss-19-t4-suricata.png)
*SS-19: T4 — Suricata dimatikan: alert POL-07 dan triage.*

![SS-20: T4 — Zeek dimatikan: pcap ring tetap merekam, alert POL-07](img/ss-20-t4-zeek.png)
*SS-20: T4 — Zeek dimatikan: pcap ring tetap merekam, alert POL-07.*

![GRAFANA-05: Celah log Zeek saat T4 skenario 2](img/grafana-05-celah-zeek.png)
*GRAFANA-05: Celah log Zeek saat T4 skenario 2 (diambil di VM-mgmt).*

### 4.7 T5 — Lingkaran respon dengan alert asli

Alert diambil dari ekspor Loki (bukan buatan): `uji/bukti/T5-alert-<jenis>.json`. Alur per jenis: coba (sebelum) → `usul` → `daftar` → `setujui --oleh sabil --durasi 10m`
→ `uji` → coba (saat diblok) → `cabut --oleh sabil` → coba (setelah) (`uji/tools/t5-respon.sh`, pencabutan dijamin oleh trap).

| Jenis | Alert asli | Sebelum | `uji` | Saat diblok | Setelah dicabut | Jejak Zeek |
|---|---|---|---|---|---|---|
| blok_alur | a-20261216-1caba44a POL-05 office→172.16.20.10:5432 | TERSAMBUNG | PASS, +4 paket dibuang | GAGAL | TERSAMBUNG | conn.log 20:31:23 SF, 20:31:23 S0, 20:31:27 S0, 20:31:34 SF |
| blok_ip | a-20261216-5b4e615a POL-02 office→203.0.113.66 | http=200 | PASS, +4 paket | http=000 | http=200 | conn.log :80 20:31:44 SF, 20:31:45 S0, 20:31:49 S0, 20:31:57 SF |
| sinkhole | a-20261216-5a0d38f1 POL-03 evil.test | NOERROR (A 203.0.113.66) | PASS, NXDOMAIN | NXDOMAIN | NOERROR | dns.log 20:32:02 NOERROR (2 sisi), NXDOMAIN (tanpa sisi resolver→luar), 20:32:05 NOERROR |
| karantina | a-20261216-6e79ddae POL-04 MAC 02:c2:37:8c:c7:76 (perangkat `t5kar`, `new_device.sh --keep`) | ping gateway 2/2 | PASS, +2 frame | 0/2 | 2/2 | conn.log 20:32:47 satu baris ICMP OTH, 8 paket keluar, 0 balasan (lihat catatan) |

Jejak Loki `{job="nfw-respon"}`: 20 peristiwa (diusulkan, disetujui, dipasang, uji_ulang `lolos=true`, dicabut) untuk keempat alert, dengan penyetuju `sabil`.
`nfw-respon daftar` di akhir: semua 9 entri (termasuk 5 entri uji lama) `rolled_back`; perangkat `t5kar` dicabut, tidak ada namespace `dev-*`.
Bukti: `uji/bukti/T5-blok_alur.txt`, `T5-blok_ip.txt`, `T5-sinkhole.txt`, `T5-karantina.txt`, `T5-karantina-colok.txt`, `T5-jejak-zeek.txt`, `T5-jejak-loki-daftar.txt`.

Catatan: untuk karantina, Zeek menggabungkan ke-8 ping ke gateway (sebelum, `uji`, saat, sesudah) dalam satu baris ICMP dan tidak mencatat balasan apa pun, juga untuk ping yang berhasil. Penyebabnya desain salinan: router menyalin paket dengan `dup to mon0` di hook **ingress** tiap port host (`/opt/nfw/lab/lab-up.sh` baris 131–134, `plug-device.sh` baris 57–58), jadi balasan yang dibuat router sendiri (gateway) keluar lewat egress dan tidak pernah tersalin; hook ingress netdev juga berjalan sebelum filter bridge, sehingga frame yang dikarantina tetap tersalin (8 paket keluar). Akibatnya, beda sebelum/saat/sesudah untuk karantina hanya terlihat dari output ping dan counter nft (+2 frame dibuang). Percobaan saat diblok pada blok_alur/blok_ip tetap tercatat Zeek sebagai S0, karena salinan diambil sebelum firewall. Usulan memakai alert asli dengan triage "TP"
dan "perlu dicek" (POL-04); keduanya diterima `nfw-respon` sesuai desain.

**Hasil T5: PASS** (4/4 jenis).

![SS-22: T5 — blok_alur dengan alert POL-05 asli](img/ss-22-t5-blok-alur.png)
*SS-22: T5 — blok_alur dengan alert POL-05 asli.*

![SS-23: T5 — blok_ip, sinkhole, karantina (ringkas)](img/ss-23-t5-lainnya.png)
*SS-23: T5 — blok_ip, sinkhole, karantina (ringkas).*

![SS-24: T5 — jejak Zeek (SF/S0/SF, NXDOMAIN) dan Loki nfw-respon](img/ss-24-t5-jejak.png)
*SS-24: T5 — jejak Zeek (SF/S0/SF, NXDOMAIN) dan Loki nfw-respon.*

![GRAFANA-06: Jejak lingkaran perbaikan T5](img/grafana-06-jejak-respon.png)
*GRAFANA-06: Jejak lingkaran perbaikan T5 (diambil di VM-mgmt).*

### 4.8 T6 — Mode enforce

Mode enforce adalah pilihan desain (bab 1.3): firewall router men-drop alur di luar matriks zona. Mode ini dinyalakan **sementara** untuk uji;
keputusan menyalakannya permanen ada pada Azza. Bukti: `uji/bukti/T6-enforce.txt`, `T6-alerts.jsonl`, `T6-harness.md`.

| Langkah | Waktu UTC (WIB) | Hasil |
|---|---|---|
| `fw-mode` → enforce, `fw-apply.sh` | 20:33:45 (03:33) | "mode=enforce, 13 alur diizinkan"; aturan pelanggaran kini `drop` |
| `lab-test.sh` | 20:33:45–20:33:53 | 5/5 PASS (lab-test membuka sementara port uji 9000/9001 khusus host uji, lalu menghapusnya; bukti T7: 0 aturan `labtest` tersisa) |
| `generator.sh selftest` + `backup-now` | 20:35:08–20:35:09 | semua aktivitas sah rc=0 (web http/https, www/cdn/update, SQL dmz→db, backup 80 MB data→443); rc=99 = penolakan lokal yang disengaja generator |
| Pemantauan generator | 20:33:45–20:42:51 (9 mnt) | 32 aktivitas rc=0, 1 rc=99 (yang disengaja), 0 gagal |
| `pol05_forbidden.sh all` | 20:41:34–20:41:50 | 3/3 alur terlarang "diblok/gagal" |
| Counter `nft` | 20:41:55 | aturan `drop` pelanggaran: 9 paket; alur sah (office→dmz 80/443, DNS, dmz→data 5432, data→internet 443) bertambah |
| Alert alur terlarang | 20:41:34, :40, :44 | 3 POL-05 **medium**, `conn_states: ["S0"]`, `blocked: 1` → harness 3/3 TP |
| Kembali ke audit, `fw-apply.sh` | 20:42:51 (03:42) | `fw-mode` audit, aturan pelanggaran kembali counter tanpa drop |

Deteksi sekunder POL-06 untuk tes b (office→203.0.113.66:53, 20:41:40Z) tidak muncul. Penyebabnya cooldown 10 menit (policy+src+dst): alert POL-06
office→203.0.113.66 terakhir ber-ts 20:31:49Z dari uji T5 blok_ip, dan 20:41:40 masih 9 mnt 51 dtk sesudahnya (`T6-enforce.txt` 20:43:22Z).
Ini konsekuensi urutan uji, bukan cacat deteksi; tes yang sama di T2e memunculkan POL-06 (`T2-harness.md`).

Catatan triage: alert POL-05 yang diblok (S0) diberi keputusan "perlu dicek" untuk 2 dari 3 alert dan "TP" untuk alert ke IP feed TI; langkah host_log
masih "(-)" karena perbaikan P2 belum terpasang.

**Hasil T6: PASS.**

![SS-25: T6 — mode enforce: lab-test, generator, alur terlarang diblok, counter nft](img/ss-25-t6-enforce.png)
*SS-25: T6 — mode enforce: lab-test, generator, alur terlarang diblok, counter nft.*

![SS-26: T6 — harness: 3 alert POL-05 medium (S0, diblok)](img/ss-26-t6-harness.png)
*SS-26: T6 — harness: 3 alert POL-05 medium (S0, diblok).*

### 4.9 T7 — Pemulihan akhir

Pukul 20:43:48–20:44:43 UTC (03:43 WIB), `uji/bukti/T7-pemulihan.txt`: 9 unit (lab, sensor, Alloy, timer health, generator) `active`; `sensor_health` `ok: true`;
`cek-namespace` 0 TERTINGGAL; 0 namespace `dev-*`; `nfw-respon daftar` 9/9 `rolled_back`, set `blok_ip`, `blok_alur`, `karantina_mac` kosong (tanpa `elements`);
file sinkhole Unbound tanpa domain; `fw-mode` audit; 0 aturan `labtest`; `lab-test.sh` 5/5 PASS; 15 paket tetap ditahan.

**Hasil T7: PASS.**

![SS-27: T7 — pemulihan akhir dan kebersihan](img/ss-27-t7-pemulihan.png)
*SS-27: T7 — pemulihan akhir dan kebersihan.*

### 4.10 Ringkasan hasil

**Matriks deteksi (runner live, commit 546451c),** dijumlahkan dari harness tiap jendela. FP di sini = alert dari **trafik normal**; alert dari uji manual
(lab-test, percobaan T5) sudah dicocokkan satu per satu dan tidak dihitung (`T1-analisis.md`, `T5-harness-catatan.md`).

| Policy | TP | FN | FP trafik normal | TN (jendela × kelompok lookalike) | Sumber |
|---|---|---|---|---|---|
| POL-01 night upload | 1 | 0 | 0 | 2 | T2c; T1, T5 |
| POL-02 beaconing | 1 | **1** (beacon 60 dtk, T3) | 0 (live); 2 di data siang offline (T1b) | 5 | T2a, T3; T1, T2, T3, T5, T6 |
| POL-03 DNS smuggling | 1 | 0 | 0 | 1 | T2b; T5 |
| POL-04 perangkat baru | 2 | 0 | 0 | — | T2d, T5 |
| POL-05 alur terlarang | 6 (3 audit high, 3 enforce medium) | 0 | 0 | — | T2e, T6 |
| POL-06 TI (sekunder) | 5 | 1 (cooldown, T6) | 0 | — | T2, T3, T6 |
| POL-07 kesehatan sensor | 2 (Suricata, Zeek) | 0 | 0 | — | T4 |

**Waktu.** Waktu deteksi (serangan dimulai → pola memenuhi kriteria): POL-01 0 dtk, POL-02 90 dtk, POL-03 20 dtk, POL-04 1 dtk, POL-05 0 dtk (`T2-harness.md`).
Latensi pipeline (kejadian → alert terlihat di Loki), diukur poller: 11–30 dtk (`T3-poller.txt`, 4 alert); batas atas kasar dari T2 69–127 dtk (tabel 4.4, dari jam ekspor manual di `T2a`..`T2e`).
POL-07: service mati → alert 18–55 dtk (timer 1 menit).

**Status per uji:** T0 PASS · T1 PASS (0 FP live; FP siang offline → P6) · T2 PASS · T3 **GAGAL** live, diperbaiki offline (P5) · T4 PASS (s4 dilewati) · T5 PASS · T6 PASS · T7 PASS.

Matriks di atas adalah hasil **runner lama 546451c**. Setelah perbaikan dipasang (21:30 UTC), kartu T2 dan T3 diulang live: hasil sebelum vs sesudah ada di 4.11.

![GRAFANA-02: Alert Tanpa Triage tetap 0 sepanjang fase 4](img/grafana-02-tanpa-triage.png)
*GRAFANA-02: Alert Tanpa Triage tetap 0 sepanjang fase 4 (diambil di VM-mgmt).*

### 4.11 Uji ulang setelah perbaikan (R1–R5, fase 4b)

**Keadaan.** Perbaikan P1–P6 masuk `origin/dev` sebagai 5 commit (518aa27..ce37e73, dipasang oleh Sabil). `nfw-runner` di VM-mgmt dipasang ulang dari
`dev` pada **21:30:00 UTC 16 Des (04:30 WIB 17 Des)**; versi lama 546451c. Kode `origin/dev` identik dengan branch `fase4` di luar `uji/` dan `laporan/`
(`uji/bukti/R0-prasyarat.txt`). Log runner ("lookback 900s") tidak terjangkau dari VM-lab (*); pemasangan diverifikasi tidak langsung lewat isi alert
(R2: POL-02 beacon 60 dtk muncul; R3: host_log POL-05 "(SF)"). Prasyarat 21:39:50 UTC: sensor aktif, fw-mode `audit`, tanpa `dev-*`,
tidak ada blokir `applied`, Loki siap, 0 alert engine sejak 20:44 UTC. Poller Loki (tiap 5 dtk) berjalan sejak 21:40:10 UTC (`uji/bukti/R-poller.txt`).
Cara, host, dan alat sama dengan T2/T3.

#### R1 — lima kartu, host sama dengan T2

Kartu dijalankan 21:40:10–21:56:16 UTC (04:40–04:56 WIB, jam malam), ekspor + harness 22:06:27 UTC (10 menit setelah kartu terakhir).
Bukti: `uji/bukti/R1a-beaconing.txt` … `R1e-pol05-forbidden.txt`, `R1-alerts.jsonl`, `R1-harness.md`, `R1-harness-run.txt`.

| Kartu | T2 (runner 546451c): alert, waktu deteksi | R1 (runner ce37e73): alert, waktu deteksi | Latensi pipeline R1 (poller) |
|---|---|---|---|
| a. beaconing office (12 × 10 dtk) | POL-02 TP 19:43:15Z (10 koneksi, CV 0,00013), 90 dtk | POL-02 TP 21:42:01Z (12 koneksi, CV 0,00011), **111 dtk** | 20 dtk |
| b. DNS smuggling office2 | POL-03 TP 19:46:58Z (39 query), 20 dtk | POL-03 TP 21:44:59Z (**1 query**, lihat analisis), 0 dtk | 17 dtk |
| c. night upload office3 (80 MB) | POL-01 TP high, 0 dtk, `baseline_p95_bytes` 0,0 | POL-01 TP **high** (04:49 WIB), 0 dtk, `baseline_p95_bytes` 0,0 (R3) | 27 dtk |
| d. perangkat baru (dev215214, 192.168.10.100) | POL-04 TP, 1 dtk | POL-04 TP, 1 dtk | 33 dtk |
| e. pol05 a/b/c | 3 × POL-05 TP, 0 dtk, host_log "(-)" | 3 × POL-05 TP, 0 dtk, host_log **"(SF)"** | 33–37 dtk |

| Policy | T2: TP / FN / FP / TN | R1: TP / FN / FP / TN |
|---|---|---|
| POL-01 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| POL-02 | 1 / 0 / 0 / 1 | 1 / 0 / 0 / 1 (health check office3, 53 kejadian) |
| POL-03 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| POL-04 | 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 |
| POL-05 | 3 / 0 / 0 / 0 | 3 / 0 / 0 / 0 |
| POL-06 (sekunder) | 4 / 0 / 0 / 0 | 4 / 0 / 0 / 0 |
| Alert / tanpa triage / validator `--final` | 13 / 0 / 13 lolos | 13 / 0 / 13 lolos |

**Analisis R1.**
- **Target tercapai: 7/7 TP, 0 FN, 0 FP.** Jumlah dan jenis alert sama persis dengan T2 (13 alert).
- Waktu deteksi beaconing 111 dtk vs 90 dtk **bukan** perlambatan dari perbaikan. `ts` alert POL-02 = koneksi terakhir yang terbaca saat polling pertama
  yang memenuhi syarat. Karena alert ber-`ts` koneksi ke-12, polling sebelumnya (≤ 30 dtk lebih awal) belum melihat koneksi ke-10 (21:41:40Z); koneksi ke-10..12 terbaca bersama pada polling berikutnya, sehingga
  alert ber-`ts` koneksi ke-12 (21:42:01Z) dan terlihat di Loki 21:42:21Z. Selisihnya (21 dtk) di bawah interval polling 30 dtk; syarat deteksi tidak berubah.
- POL-03 berbunyi dari 1 query: query pertama kartu (21:44:59Z) jatuh sendirian di bucket 5 menit 21:40–21:45, dan aturan rasio TXT > 50% tidak punya jumlah
  minimum (`R1b-dns-smuggling.txt`). Kode POL-03 tidak berubah sejak 546451c, jadi ini sifat lama yang baru terlihat karena kebetulan jam, bukan regresi.
  Dicatat sebagai temuan F1 (bab 5, bab 6).
- Latensi pipeline alert utama 17–37 dtk (T3–T4: 11–30 dtk). Batas atasnya kira-kira interval polling 30 dtk + tunda tulis Zeek/Alloy; tidak ada tanda
  runner melambat karena lookback 3× lebih panjang.

#### R2 — beacon lambat (ulang T3)

`beaconing.sh --host office2 --interval 60 --count 12`, 22:06:34–22:17:34 UTC (05:06–05:17 WIB). Bukti: `uji/bukti/R2-beacon-lambat.txt`,
`R2-alerts.jsonl`, `R2-harness.md`, `R-poller.txt`.

| | T3 (runner 546451c, lookback 5 mnt) | Simulasi offline P5 (fase 4) | **R2 (runner ce37e73, lookback 15 mnt)** |
|---|---|---|---|
| POL-02 | **FN** | POL-02 pada koneksi ke-10 (20:19:07Z), dilaporkan polling 23 dtk kemudian | **TP** pada koneksi ke-10: `ts` 22:15:34Z, terlihat di Loki 22:15:54Z (20 dtk) |
| Metrik POL-02 | — | 10 koneksi, CV ≈ 0 | 10 koneksi, rerata 60,012 dtk, CV 0,00001, `window_start` 22:06:34Z |
| Waktu deteksi (mulai tes → kriteria) | — | 540 dtk | 540 dtk (9 interval × 60 dtk) |
| POL-06 (TI) | 2 alert (20:10:07Z, 20:20:07Z; alert kedua berisi 5 koneksi) | — | 2 alert (22:06:34Z, 22:16:34Z = tepat setelah cooldown 600 dtk); alert kedua berisi **11 koneksi** (F2) |
| Harness | FN | — | **TP**, 0 FP, TN 1 (office3 health check, 44 kejadian); 3 alert, validator 3/3 |

#### R3 — isi alert setelah perbaikan

Bukti: `uji/bukti/R3-isi-alert.txt`, `R3-pol01-baseline.txt`, `R3-loki-limit.txt`; alat `uji/tools/r3_dobel.py`, `uji/tools/r3_pol01_riwayat.py`.

| Pemeriksaan | T2 (546451c) | R1/R2 (ce37e73) | Hasil |
|---|---|---|---|
| P2: `triage.host_log` POL-05 | "Cek conn_state firewall **(-)**" (3 alert) | "Cek conn_state firewall **(SF)**" (3 alert), sesuai `metrics.conn_states` ["SF"] | **PASS** |
| P4: metrik POL-01 | `baseline_p95_bytes` 0.0, `baseline_windows` 1008 | `baseline_p95_bytes` 0.0, `baseline_windows` 1008 | sesuai harapan, efek P4 **belum teramati** (lihat bawah) |
| Alert dobel: policy + src + dst + `ts` sama | — | 0 | **PASS** |
| Alert dobel: dua alert sepolicy berbagi uid Zeek | — | 1 pasang (POL-06 office2, alert kedua R2 memuat koneksi pertama) | bukan alert dobel, bukti tumpang tindih (F2) |

**Nilai baseline POL-01.** `baseline_windows` = `ceil(baseline_period / window)` = 7 hari / 10 menit = 1008. Ini **konstanta**, bukan jumlah window yang sudah
berisi riwayat (temuan F3). p95 dihitung atas 1008 window termasuk yang kosong, jadi p95 > 0 baru setelah lebih dari 5% window (51 window ≈ 8,5 jam aktivitas)
berisi byte keluar. Riwayat baru mulai saat runner dipasang ulang 21:30 UTC. Tiruan riwayat runner dari `conn.log` 21:30–21:58 UTC dengan kode `dev`
(`R3-pol01-baseline.txt`) memberi office3 4 window terisi (714, 1.431, 83.899.034, 714 byte) dan p95 = 0,0, sama dengan alert live. Jadi nilai 0,0 di R1
**benar untuk saat ini**, tetapi belum membuktikan P4 bekerja live. Bila runner tidak kehilangan state, p95 host office diperkirakan > 0 sekitar
06:00 UTC 17 Des (13:00 WIB) (*). Keputusan POL-01 tetap ditentukan minimum 50 MB: byte keluar office3 di luar kartu hanya 714–1.431 per window.

**Alert dobel.** Dengan lookback 15 menit setiap kejadian terbaca di ±30 polling. Cooldown engine dihitung dari `ts` kejadian (`detect/flood.py`), sehingga
kejadian yang sama yang terbaca ulang selalu ditekan: tidak ada dua alert dengan kunci dan `ts` yang sama. Tiruan detektor POL-01 tanpa cooldown
memunculkan kejadian 21:49:50Z di 11 polling; live hanya 1 alert. Yang berubah adalah **isi bukti POL-06** (temuan F2): alert POL-06 yang lahir setelah cooldown
lewat ikut memuat record kejadian sebelumnya yang masih di lookback, misalnya alert POL-06 R1e (21:56:14Z) memuat 2 koneksi beacon R1a (`dst_ports` [53, 80]),
dan alert POL-06 kedua R2 (22:16:34Z) memuat 11 koneksi termasuk koneksi pertama yang sudah dilaporkan alert POL-06 pertama (T3: 5 koneksi). Jumlah alert sama
dengan T2/T3; ringkasan "N kejadian" dan jendela buktinya melebar.

**Batas query Loki.** Lookback 15 menit menaikkan jumlah baris per query. Puncak `{job="zeek"}` per 15 menit sejak 13 Des: 3.890 baris
(15 Des 04:30 UTC), rata-rata 356, di bawah limit 5.000 (`R3-loki-limit.txt`). Trafik 1,3× puncak itu akan memotong baris tertua; runner kini mencetak peringatan.

**Analisis R2.** FN T3 tertutup. Alert lahir tepat pada koneksi ke-10, sama dengan prediksi simulasi offline P5 (`T3-sim-fase4-lookback-policy.jsonl`), dan
terlihat di Loki 20 dtk kemudian. Ini juga memvalidasi `sim_runner.py` sebagai alat uji ulang offline. Dengan lookback 15 menit dan syarat ≥ 10 koneksi dalam
15 menit, batas teoretis POL-02 kini interval ±100 dtk (10 koneksi = 9 interval ≤ 900 dtk); beacon lebih lambat dari itu tetap di luar jangkauan POL-02
**sesuai desain policy** (`window: 15m`), bukan karena runner. Belum diuji live untuk interval 90–100 dtk.

#### R4 — alert palsu sejak pemasangan

Semua alert engine sejak pemasangan diekspor dan dicocokkan dengan run log kartu R1/R2 (harness `--since 2026-12-16T21:30:00Z --until 2026-12-16T22:31:12Z`).
Bukti: `uji/bukti/R4-fp.txt`, `R4-alerts.jsonl`, `R4-harness.md`, `R4-sim-dev.jsonl`, `R4-sim-tanpa-allowlist.jsonl`; alat `uji/tools/r4_cv_scan.py`.

Jendela 21:30:00–22:31:12 UTC (04:30–05:31 WIB 17 Des, ±1 jam, generator mode jarang): **16 alert, semuanya berasal dari 8 tes kartu R1/R2**
(run log `/var/log/nfw-scenarios/runs.jsonl`). Harness atas seluruh jendela (`R4-harness.md`): POL-01 1 TP, POL-02 2 TP, POL-03 1 TP, POL-04 1 TP,
POL-05 3 TP, POL-06 5 TP, **0 FN, 0 FP**, TN 1 (health check office3, 122 kejadian); 0 alert tanpa triage; validator `--final` 16/16 (`R4-validasi.txt`).
Tidak ada kandidat FP untuk dilacak; yang dilacak di bawah adalah kelompok yang paling mungkin menjadi FP.

Pelacakan dua kelompok yang paling dekat dengan POL-02 (`r4_cv_scan.py`, syarat POL-02 tanpa allowlist/cooldown, 21:30–22:30 UTC):

| Kelompok | Koneksi / jam | Jendela 15 mnt dengan ≥ 10 koneksi | CV terkecil | Yang mencegah alert |
|---|---|---|---|---|
| office3 → web 172.16.10.10:80 (health check, lookalike POL-02) | 117 | 108 | 0,0000 | **allowlist** (ambang CV tidak berperan: tanpa allowlist simulasi memberi 6 alert POL-02) |
| office3 → resolver :53 (health check) | 124 | 115 (83 lolos batas interval) | 0,0000 | **allowlist** (tanpa allowlist: 3 alert) |
| dmz web → DB 172.16.20.10:5432 (web_to_db, sumber FP T1b) | 17 | **0** (jeda 145–287 dtk di mode malam) | — | jumlah koneksi tidak pernah mencapai 10 per 15 menit |
| dmz web → resolver :53 | 17 | 0 | — | idem |

Simulasi runner dengan kode `dev` atas log Zeek yang sama (21:30–22:29 UTC) menghasilkan 16 alert dengan kunci (policy, src, dst) **identik** dengan live;
12 `ts` sama persis, 4 berbeda 10–23 dtk karena fase polling (`R4-fp.txt`). Jadi simulator tetap sahih untuk runner baru.

**Analisis R4.** Tidak ada FP baru sejak pemasangan. Namun jendela ini **tidak menguji** risiko utama P5/P6: FP POL-02 dari web_to_db hanya muncul pada
kepadatan jam kerja (T1b, siang 16 Des), sedangkan R4 berjalan pada jam malam WIB saat generator di mode jarang. Untuk jam kerja, bukti yang ada masih
offline: gabungan P5+P6 atas data 13–16 Des memberi 0 FP POL-02 (`P6-gabungan.txt`), dengan jarak CV ke FP sah terdekat 0,027. Pengamatan live jam kerja
(mulai 01:00 UTC / 08:00 WIB) perlu dilakukan sebelum demo (*).

#### R5 — pemulihan

22:31:20–22:31:22 UTC (`uji/bukti/R5-pemulihan.txt`): tidak ada namespace `dev-*`; `nfw-respon daftar` 0 `applied`; fw-mode `audit`;
`cek-namespace.sh` 0 TERTINGGAL; semua unit lab/sensor/Alloy/generator `active`, timer `sensor-health` dan `nfw-respon-kedaluwarsa` aktif.
Poller Loki yang dijalankan untuk uji dihentikan. **R5 PASS.**

#### Ringkasan sebelum vs sesudah perbaikan

| Ukuran | Sebelum (runner 546451c: T2, T3) | Sesudah (runner ce37e73: R1, R2) |
|---|---|---|
| Kartu bawaan (7 tes) | 7 TP, 0 FN, 0 FP | 7 TP, 0 FN, 0 FP |
| Beacon lambat 12 × 60 dtk | **FN** | **TP** (koneksi ke-10, 540 dtk) |
| POL-06 sekunder | 4 TP (T2) + 2 alert (T3) | 4 TP (R1) + 2 alert (R2) |
| Waktu deteksi POL-01 / 02 / 03 / 04 / 05 (dtk) | 0 / 90 / 20 / 1 / 0 | 0 / 111 / 0 / 1 / 0 (beda 02 dan 03 = fase polling dan batas bucket, bukan perbaikan) |
| Latensi pipeline (kejadian → terlihat di Loki) | 11–30 dtk (T3–T4) | 17–37 dtk (R1–R2) |
| host_log triage POL-05 | "(-)" | "(SF)" |
| `baseline_p95_bytes` POL-01 | 0,0 (baseline tidak pernah terisi) | 0,0 (riwayat baru sejak 21:30 UTC; efek P4 belum teramati) |
| Alert dobel | — | 0; bukti POL-06 tumpang tindih (F2) |
| FP sejak pemasangan | — | 0 (21:30–22:31 UTC, jam malam WIB) |
| Alert tanpa triage / validator `--final` | 0 / T2 13/13, T3 4/4 | 0 / R1 13/13, R2 3/3, seluruh jendela 16/16 |

**Hasil fase 4b:** R1 PASS · R2 PASS (FN T3 tertutup) · R3 PASS dengan catatan (P4 belum teramati, F2, F3) · R4 PASS (0 FP, hanya jam malam) · R5 PASS.
Temuan baru F1–F3 tidak menimbulkan FN/FP pada uji ini dan dicatat sebagai usulan (bab 5.2, bab 6); sesuai aturan uji tidak ada perbaikan di sistem.

**Rekomendasi untuk demo: tetap memakai runner ce37e73, tidak rollback.** Alasan: (1) semua kartu bawaan tetap TP dengan jumlah alert yang sama (R1 vs T2);
(2) FN beacon 60 dtk tertutup (R2), padahal rollback mengembalikan FN itu dan host_log "(-)"; (3) 0 FP, 0 alert tanpa triage, 0 alert dobel, latensi tetap
≤ 37 dtk; (4) simulasi kode baru cocok dengan live, jadi perilaku jam kerja yang diuji offline (0 FP POL-02, `P6-gabungan.txt`) dapat dipercaya sebagai
perkiraan. Syaratnya: amati alert pada jam kerja 17 Des (mulai 01:00 UTC / 08:00 WIB) sebelum demo, karena risiko utama P5/P6 (FP POL-02 dari jeda acak
generator, jarak CV 0,027) belum teramati live. Rollback ke 546451c layak dipertimbangkan bila muncul FP POL-02 dari dmz/office pada jam kerja atau runner
mencetak peringatan limit Loki; keputusan ada pada manusia. Log runner di VM-mgmt sebaiknya diperiksa manusia untuk error (*), karena tidak terjangkau dari VM-lab.

![SS-28: R0 — origin/dev ce37e73 dan prasyarat uji ulang](img/ss-28-r0-prasyarat.png)
*SS-28: R0 — origin/dev ce37e73 dan prasyarat uji ulang.*

![SS-29: R1 — lima kartu ulang: harness 7/7 TP](img/ss-29-r1-harness.png)
*SS-29: R1 — lima kartu ulang: harness 7/7 TP.*

![SS-30: R1/R2 — latensi pipeline (poller Loki)](img/ss-30-r-poller.png)
*SS-30: R1/R2 — latensi pipeline (poller Loki).*

![SS-31: R1b — POL-03 lahir dari 1 query (batas bucket 5 menit)](img/ss-31-r1b-bucket.png)
*SS-31: R1b — POL-03 lahir dari 1 query (batas bucket 5 menit).*

![SS-32: R2 — beacon lambat 60 dtk kini terdeteksi POL-02](img/ss-32-r2-beacon-lambat.png)
*SS-32: R2 — beacon lambat 60 dtk kini terdeteksi POL-02.*

![SS-33: R3 — isi alert setelah perbaikan (P2, P4, alert dobel)](img/ss-33-r3-isi-alert.png)
*SS-33: R3 — isi alert setelah perbaikan (P2, P4, alert dobel).*

![SS-34: R3 — riwayat baseline POL-01 sejak runner dipasang ulang](img/ss-34-r3-baseline.png)
*SS-34: R3 — riwayat baseline POL-01 sejak runner dipasang ulang.*

![SS-35: R4/R5 — alert palsu sejak pemasangan dan pemulihan akhir](img/ss-35-r4-r5.png)
*SS-35: R4/R5 — alert palsu sejak pemasangan dan pemulihan akhir.*

![GRAFANA-08: Dashboard saat uji ulang R1–R2](img/grafana-08-uji-ulang.png)
*GRAFANA-08: Dashboard saat uji ulang R1–R2 (diambil di VM-mgmt).*

## 5. Masalah yang ditemukan dan perbaikannya

### 5.1 Selama fase 4 (16–17 Des 2026)

Semua perbaikan di bawah **ditemukan dan diuji saat pengujian fase 4 (dengan bantuan Claude Code)** dan disusun sebagai commit lokal branch `fase4`
(bundle `~/fase4.bundle`). Sabil kemudian **memasukkannya ke `origin/dev`** sebagai 5 commit (518aa27..ce37e73, isi kode identik) dan **memasang ulang
`nfw-runner` dari `dev` pada 21:30:00 UTC 16 Des (04:30 WIB 17 Des)**; lalu semuanya diuji ulang live (R1–R5, subbab 4.11). Pemilik kode tetap
seperti kolom "Pemilik"; persetujuan isi perbaikan oleh pemilik masing-masing (*) belum tercatat di repo. Rincian lengkap: `uji/PERUBAHAN.md`.

| ID | Masalah (gejala) | Penyebab | Perbaikan | Pemilik | Bukti uji ulang | Status pemasangan |
|---|---|---|---|---|---|---|
| P1 | Harness tidak bisa menilai jendela pasif tanpa kartu (keluar "tidak ada tes") | jendela harness selalu = akhir tes terakhir + 15 mnt | opsi `--until` | Azza | `T1-harness.md` | alat uji; masuk `dev` 518aa27; dipakai di harness R1/R2 |
| P2 | Triage POL-05 selalu "Cek conn_state firewall (-)" | triage membaca `metrics.conn_state`, detektor menulis `metrics.conn_states` (list) | baca `conn_states` (fallback `conn_state`) + 1 tes | Arfa | `P2-triage-conn-states.txt`: 3 alert asli "(-)" → "(SF)" | dipasang 21:30 UTC (commit 1889719); diuji ulang **R1/R3**: 3 alert POL-05 live "(SF)" (`R3-isi-alert.txt`) |
| P3 | Harness: 5 alert POL-06 dihitung FP; tes POL-05 b dicocokkan dengan alert tes a | kartu memakai indikator TI lab (POL-06 benar berbunyi) tapi harness hanya kenal 1 POL per tes; `match()` tidak memeriksa tujuan | cocokkan tujuan; POL-06 sebagai deteksi sekunder untuk kartu yang menyentuh indikator TI + 3 tes | Azza | `T2-harness-awal.md` (5 FP) vs `T2-harness.md` (0 FP, POL-06 4 TP), alert yang sama | alat uji; masuk `dev` 518aa27; diuji ulang **R1** (POL-06 4 TP, 0 FP, `R1-harness.md`) |
| P4 | Baseline POL-01 selalu 0 (`baseline_p95_bytes: 0.0`) | detektor menghitung baseline 7 hari hanya dari 5 menit log yang diberikan runner per polling | riwayat byte per host per window lintas polling (dedup per uid, state file), tujuan per window + 4 tes | Aura | `P4-pol01-baseline.txt`: simulasi 13–16 Des, daftar alert identik (145), p95 host office 0.0 → ~5 KB | dipasang 21:30 UTC (d990230); diuji ulang **R1c/R3**: POL-01 TP, p95 masih 0,0 karena riwayat baru dimulai 21:30 UTC (butuh ±8,5 jam aktivitas agar p95 > 0, `R3-pol01-baseline.txt`); efeknya belum teramati live (*) |
| P5 | Beacon 12 × 60 dtk tidak memunculkan POL-02 di runner live (T3 FN) | runner membaca lookback 5 menit, POL-02 butuh ≥ 10 koneksi dalam 15 menit; hanya 5–6 koneksi pernah terlihat | lookback runner = jendela terpanjang di policy (`Config.longest_window()`, kini 900 dtk); peringatan bila query Loki mencapai limit 5000 + 1 tes | Aura | `T3-sim-546451c-lookback300.jsonl` (0 POL-02, sama dengan live) vs `T3-sim-fase4-lookback-policy.jsonl` (POL-02 20:19:07Z); dampak 3 hari: `P5-lookback.txt` | dipasang 21:30 UTC (9789999); diuji ulang **R2**: beacon 12 × 60 dtk kini POL-02 TP pada koneksi ke-10 (`R2-harness.md`) |
| P6 (penyetelan) | FP POL-02 dari jeda acak generator (T1b: 2; setelah P5: 3 lain) | ambang CV 0,2 menerima jitter acak sah (CV 0,177–0,1997) | `max_interval_cv` 0,2 → 0,15 | Aura (ambang), Azza (policy.yaml) | `P5-cv-evaluasi.txt`: beacon serangan CV ≤ 0,00012, 0 FP dengan 0,15; gabungan P5+P6 `P6-gabungan.txt`: POL-02 3 hari 10 → 7, semua TP tetap | dipasang 21:30 UTC (ce37e73, commit terpisah agar mudah ditolak); diuji ulang **R1/R2/R4**: beacon kartu CV ≤ 0,00011 tetap TP; FP POL-02 sejak pemasangan: lihat R4 |

Catatan P4: versi pertama perbaikan memunculkan 3 alert POL-01 baru dengan tujuan salah (203.0.113.80) di simulasi, karena tujuan masih diambil dari batch polling saja.
Ini tertangkap oleh perbandingan sebelum/sesudah dan diperbaiki sebelum commit. Perbaikan P4 tidak mengubah ambang; p95 tetap dihitung atas semua window 7 hari
termasuk yang kosong, sehingga host yang aktif di < 5% window tetap ber-baseline 0 (keterbatasan desain policy, bab 6).

Catatan P5/P6: P5 sendiri **menambah** FP POL-02 (2 FP siang hilang, 3 FP lain muncul) karena jendela 15 menit kini terlihat utuh; karena itu P5 dan P6
diusulkan bersama. Efek samping P5 yang diketahui: alert POL-05 kedua untuk alur yang sama dapat tertunda hingga ±5 menit (record lama tetap di lookback dan
tertahan cooldown). Nilai CV 0,15 dipilih sebagai perubahan terkecil yang menghapus semua FP teramati; jarak ke FP sah terendah hanya 0,027, jadi
perlu dipantau. Di luar POL-02, gabungan P5+P6 memunculkan +3 POL-05 dan +1 POL-06 di batas awal data simulasi (13 Des 20:53Z), artefak awal simulasi (`P6-gabungan.txt`).

![SS-13: P2 — triage POL-05 sebelum/sesudah](img/ss-13-p2-triage.png)
*SS-13: P2 — triage POL-05 sebelum/sesudah.*

![SS-14: P4 — baseline POL-01 sebelum/sesudah (simulasi 3 hari)](img/ss-14-p4-baseline.png)
*SS-14: P4 — baseline POL-01 sebelum/sesudah (simulasi 3 hari).*

![SS-17: P5/P6 — CV interval POL-02: FP sah vs beacon serangan](img/ss-17-p6-cv.png)
*SS-17: P5/P6 — CV interval POL-02: FP sah vs beacon serangan.*

![SS-18: P6 — hasil gabungan lookback 900 + CV 0.15](img/ss-18-p6-gabungan.png)
*SS-18: P6 — hasil gabungan lookback 900 + CV 0.15.*

### 5.2 Temuan uji ulang fase 4b (belum diperbaiki)

Sesuai aturan uji ulang, temuan ini **tidak diperbaiki di sistem**; bukti dan usulan ada di `uji/PERUBAHAN.md` (bagian fase 4b). Tidak satu pun menimbulkan FN atau FP pada R1–R4.

| ID | Gejala | Penyebab | Usulan | Pemilik | Bukti | Terkait perbaikan? |
|---|---|---|---|---|---|---|
| F1 | POL-03 berbunyi dari 1 query TXT (R1b, `query_count` 1) | jendela POL-03 berupa bucket 5 menit tetap; aturan rasio TXT > 50% tanpa jumlah query minimum | syarat minimal query untuk aturan rasio TXT, atau jendela geser | Aura | `R1b-dns-smuggling.txt` | tidak; kode POL-03 sama sejak 546451c |
| F2 | Bukti alert POL-06 menggabungkan kejadian lama yang masih di lookback (R1e: koneksi beacon R1a ikut; R2: alert kedua berisi 11 koneksi, termasuk yang sudah dilaporkan) | detektor TI mengelompokkan semua record lookback; lookback kini 15 menit | pakai hanya record setelah alert terakhir untuk kunci yang sama | Arfa | `R1e-pol05-forbidden.txt`, `R2-alerts.jsonl`, `R3-isi-alert.txt` | ya, efek samping P5 (jumlah alert tidak berubah) |
| F3 | `baseline_windows: 1008` di alert POL-01 terbaca seolah baseline sudah lengkap | metrik itu konstanta `ceil(7 hari / 10 menit)` | tambah metrik jumlah window yang berisi riwayat | Aura | `R3-isi-alert.txt`, `R3-pol01-baseline.txt` | ya, membuat efek P4 sulit dinilai dari alert |

### 5.3 Sebelum fase 4 (dari catatan anggota)

| Tanggal | Masalah | Penanganan | Sumber |
|---|---|---|---|
| 14 Des 2026 | Setelah lab dibangun ulang, Zeek (dan pada kejadian lain Suricata, ~21:18–21:22 WIB) tetap berjalan di namespace lama: `active` tapi tidak menerima paket | lab dan 13 service diurus systemd (`nfw-lab.service`, drop-in `PartOf`), `cek-namespace.sh` | bahan Sabil |
| 14 Des 2026 | Setelah reboot, 1 baris `conn.log` dan 1 baris `stats.log` masuk Loki terpotong, panel dashboard dengan `\| json` gagal | Zeek menunggu Alloy siap (`tunggu-alloy.sh`); baris rusak tetap di Loki sampai retensi 30 hari; panel diberi `\| __error__=""` | bahan Sabil, Sisa-Pekerjaan |
| 14 Des 2026 | Saat Zeek berhenti, sisa log ditimpa Zeek berikutnya (5 koneksi hilang) | `simpan-sisa-log.sh` memindah sisa ke arsip | bahan Sabil |
| sebelum 16 Des | Riwayat branch lama `rheza/sensor` memuat kunci privat (`server_key.pem`) dari repo lama | isi dipindah ke `rheza/sensor-v2` tanpa riwayat itu; anggota diminta clone ulang; status penggantian kunci lama (*) | Sisa-Pekerjaan |
| sebelum 16 Des | Rule Suricata 3 (data→internet) menandai backup sah 443 | rule kini `!443` (`sensor/suricata/nfw.rules` baris 10) | Sisa-Pekerjaan, repo |
| sebelum 16 Des | MAC host berubah setiap lab dibangun ulang → semua host akan dianggap perangkat baru | MAC tetap per host | bahan Sabil |

## 6. Keterbatasan dan pekerjaan lanjutan

| Keterbatasan | Dampak yang diketahui | Bukti | Langkah lanjutan |
|---|---|---|---|
| Perbaikan P2, P4, P5, P6 baru terpasang 21:30 UTC 16 Des dan diuji ulang ±1 jam pada jam malam WIB | R1/R2 lolos, tetapi FP POL-02 jam kerja (risiko P5/P6) baru dinilai offline; efek baseline P4 baru terlihat setelah ±8,5 jam riwayat | 4.11, `uji/PERUBAHAN.md` | amati alert jam kerja 17 Des sebelum demo; cek `baseline_p95_bytes` alert POL-01 berikutnya |
| Beacon dengan interval > ±100 dtk | di luar jangkauan POL-02 menurut desain (≥ 10 koneksi dalam `window: 15m`); hanya POL-06 bila tujuan ada di feed TI | 4.11 R2 | jendela POL-02 lebih panjang (lookback runner ikut otomatis, P5) dengan menimbang beban query Loki |
| POL-01: p95 atas 1008 window 7 hari termasuk window kosong | host yang aktif di < 5% window tetap ber-baseline 0, aturan "10× p95" tidak berpengaruh untuk host itu | P4 | pertimbangkan p95 hanya atas window aktif, atau baseline per jam-dalam-sehari |
| POL-02: ambang CV 0,2 menerima jitter acak sah | FP pada trafik generator dengan jeda acak (dmz→DB/resolver, office→resolver) | T1b, P5 | ditangani P6 (0,15), lihat baris berikut |
| **Pertukaran P6** (CV 0,2 → 0,15, terpasang 21:30 UTC 16 Des) | kepekaan POL-02 terhadap beacon **dengan jitter** turun: untuk jitter seragam ±j, CV ≈ j/√3, jadi batas jitter yang masih terdeteksi turun dari ±34,6% (CV 0,2) ke ±26% (CV 0,15). Malware yang memakai jitter ±30% (lazim di framework C2) (*) kini lolos POL-02. Di sisi lain, jarak ambang ke FP sah terdekat yang teramati hanya **0,027** (CV 0,17717, dmz→DB/resolver, `P5-cv-evaluasi.txt`); trafik sah dengan jeda sedikit lebih teratur akan kembali menjadi FP | `P5-cv-evaluasi.txt`, `P6-gabungan.txt`, R2 | pantau CV alert POL-02 dan TN lookalike; pertimbangkan fitur tambahan (ukuran payload seragam, tujuan di luar zona, TI) daripada hanya menurunkan CV |
| POL-03 dicatat dua sisi (klien→resolver dan resolver→luar) | satu serangan = 2 alert POL-03 (+ POL-06) | T2b | korelasi alert resolver dengan klien di triage |
| POL-03 tanpa jumlah query minimum untuk aturan rasio TXT; jendela berupa bucket 5 menit tetap (`int(ts // 300)`), bukan jendela geser | satu query TXT berlabel panjang dan acak sudah cukup untuk alert high. Di R1b query pertama kartu (21:44:59Z) jatuh sendirian di bucket 21:40–21:45, sehingga alert lahir dari 1 query (rasio TXT 100%). Tidak ada FP yang teramati (lookalike CDN memakai query A), tetapi satu lookup TXT sah berlabel hash akan menjadi alert (*) | `R1b-dns-smuggling.txt` | syarat minimal query (mis. ≥ 10) untuk aturan rasio TXT; jendela geser (pemilik: Aura) |
| Lookback 15 menit (P5) membuat bukti POL-06 bisa menggabungkan dua kejadian terpisah | alert POL-06 R1e (21:56:14Z, office→203.0.113.66) memuat 2 koneksi beacon R1a (21:41:51Z, 21:42:01Z): `window_start` 21:41:50Z, `dst_ports` [53, 80], "3 kejadian". Bukan alert dobel (cooldown per `ts` kejadian), tetapi ringkasan dan jendela bukti melebar | `R1e-pol05-forbidden.txt`, R3 | POL-06 cukup memakai record sejak alert terakhir untuk kunci yang sama (pemilik: Arfa) |
| Query Loki dibatasi 5000 baris per polling (`direction=backward`) | saat trafik sangat ramai baris tertua di lookback terpotong; dengan lookback 15 menit puncak teramati 3.890 baris (78% limit, 15 Des 04:30 UTC) | kode `detect/sources.py`, `R3-loki-limit.txt` | peringatan sudah ada (P5); paginasi |
| Paket lab ditahan (`apt-mark hold`, 15 paket) | Zeek, Suricata, nginx, PostgreSQL, Unbound, Alloy dll. tidak mendapat update keamanan otomatis | `T0-prasyarat.txt` | jadwalkan update manual setelah demo |
| Matriks zona per zona, bukan per host | izin office→dmz:53 juga berlaku ke server web, bukan hanya resolver | `policy/zones.yaml` | aturan per host butuh perubahan kontrak zones.yaml |
| IPv6 tidak dinilai POL-04/POL-05; skema alert hanya IPv4 | serangan lewat IPv6 tidak terdeteksi | kode detektor | lab hanya IPv4 |
| Alert Suricata belum masuk Loki/triage | triage selalu "belum ada korelasi signature" | T2 alert | kirim `eve.json` ke Loki, korelasi di triage |
| Agen log host tidak ada di lab | langkah triage "host_log" hanya saran pemeriksaan | triage note | — |
| Uji live seluruhnya pada jam malam WIB | lookalike jam kerja (POL-03 CDN) hanya diuji offline (T1b) | T1, T1b | ulang T1 live pada jam kerja |
| Uji manual di luar skrip kartu tidak masuk run log | harness menghitungnya FP sampai dicocokkan manual | T1 | jalankan uji manual lewat `lib.sh`/run log |
| Cooldown 10 menit per (policy, src, dst) | serangan berulang ke tujuan yang sama dalam 10 menit tidak memunculkan alert baru (T6: POL-06 sekunder tertelan) | T6 | tampilkan hitungan kejadian yang ditekan di alert berikutnya |
| POL-07 skenario 4 (Alloy mati) dan ambang disk > 80% / namespace salah tidak diuji ulang di fase 4 | dibuktikan oleh insiden nyata 16 Des 16:42:31Z (Alloy) dan unit test saja | T4 | uji terjadwal |
| Zeek buta ±3 dtk setiap kali menyala | koneksi di jendela itu hanya ada di pcap ring | bahan Sabil, T4 | — |
| Aturan SSH NSG menerima sumber mana pun | permukaan serangan SSH | bahan Sabil | batasi sumber bila memungkinkan |


## 7. Kesimpulan

Jawaban atas tujuan di 1.2, dengan angka dari bab 4:

1. **Lab dan sensor.** Lab 4 zona berjalan sebagai layanan systemd. `lab-test.sh` 5/5 PASS di mode audit (T0, T7) dan enforce (T6). Salinan paket ke sensor
   tidak dobel dan tetap merekam percobaan yang diblok (S0 di T5 dan T6). Tidak ada proses tertinggal di namespace lama setelah semua uji.
2. **Deteksi 4 kartu.** Kartu bawaan terdeteksi semua, baik pada runner lama 546451c (T2) maupun setelah perbaikan dipasang (R1): masing-masing
   7/7 tes TP (POL-01..05), 0 FN, 0 FP, POL-06 sekunder 4/4. Night upload pada jam malam ber-severity high. Pola memenuhi kriteria 0–111 dtk setelah
   serangan mulai; alert terlihat di Loki 11–37 dtk setelah kejadian (poller T3–T4, R1–R2).
   **Sebelum perbaikan** beacon dengan interval 60 dtk **tidak** terdeteksi POL-02 (T3, FN). **Setelah** P5/P6 dipasang (21:30 UTC) beacon yang sama
   terdeteksi pada koneksi ke-10 (R2, TP, 540 dtk). Baseline POL-01 (P4) sudah dikumpulkan sejak pemasangan, tetapi nilainya masih 0 karena riwayat baru
   ±1 jam; efeknya belum bisa dibuktikan live (R3).
3. **Threat intel dan triage.** 38 alert asli selama uji (16 Des 17:40–20:45 UTC) semuanya punya triage; validator `--final` lolos 38/38 (`SEMUA-validasi.txt`).
   POL-06 berbunyi di 5 dari 6 tes kartu yang menyentuh indikator TI lab; yang tersisa tertelan cooldown (T6). Satu cacat isi triage (P2: host_log POL-05 "(-)")
   ditemukan, diperbaiki, dan setelah dipasang terbukti live ("(SF)", R3). Uji ulang R1–R2: 16/16 alert lolos validator, 0 tanpa triage.
4. **Zona manajemen dan dashboard.** Runner dan Loki di VM-mgmt memproses log VM-lab ujung ke ujung (semua alert bab 4 dibaca dari Loki VM-mgmt).
   Dashboard Grafana tidak terjangkau dari VM-lab; bukti visualnya diambil terpisah (GRAFANA-01..07) (*).
5. **Pengukuran.** FP trafik normal di 2 jam live = 0, dan 2 lookalike TN (T1). Data jam kerja offline memberi 2 FP POL-02 dari jeda acak generator (T1b);
   ambang CV diturunkan 0,2 → 0,15 berdasarkan data (P6, terpasang 21:30 UTC). Sejak pemasangan 0 FP dalam ±1 jam (R4, jam malam WIB); jam kerja belum diamati live.
   Pertukarannya: beacon dengan jitter seragam di atas ±26% kini lolos POL-02 (sebelumnya ±34,6%), dan jarak ambang ke FP sah terdekat hanya 0,027 (bab 6). POL-07 mendeteksi Suricata dan Zeek mati dalam 18–55 dtk, dengan triage TP/P1 (T4).
   Sebagai tambahan di luar syarat, lingkaran perbaikan memblokir lalu memulihkan keempat jenis tindakan dengan alert asli (T5).

**Keputusan yang perlu diambil manusia:**
- Perbaikan P1–P6 sudah dipasang Sabil (21:30 UTC); persetujuan isi oleh pemilik (Azza P1/P3, Arfa P2, Aura P4/P5, Aura/Azza P6) belum tercatat di repo (*).
- Tetap memakai runner ce37e73 untuk demo atau rollback ke 546451c (rekomendasi uji ulang: **tetap memakai ce37e73**, dengan pengamatan jam kerja sebelum demo; rollback bila muncul FP POL-02 dari generator; alasan di 4.11).
- Usulan temuan fase 4b: F1 (Aura), F2 (Arfa), F3 (Aura).
- Kapan mode enforce dinyalakan permanen. T6 menunjukkan enforce tidak memutus aktivitas sah yang diuji; keputusan tetap pada Azza.


## 8. Lampiran

### A. Kontribusi anggota

Jumlah commit di `origin/dev` (`git shortlog -sn origin/dev` per ce37e73, 77 commit termasuk merge; satu orang bisa memakai beberapa nama author):

| Anggota | Nama author git | Commit | Bagian yang dibangun |
|---|---|---|---|
| Sabil | crosss78, Sabil | 30 + 3 = 33 (termasuk 5 commit pemasangan P1–P6) | lab namespace + mirror + DNS/web/DB lab, systemd `nfw-lab`, firewall zona (audit/enforce), detektor POL-04/05, `nfw-respon`, Alloy/Loki, runner sebagai service, dokumen `docs/` |
| Aura | Aura, aura syahzanani, swiftiesbwery | 11 + 6 + 3 = 20 | engine, baseline, POL-01/02/03, allowlist, risk scoring, `detect/runner.py`; pemilik repo (merge PR) |
| Azza | zaraalfarabi, AZ ZAHRA FIDDIEN ALFARABI | 8 + 1 = 9 | `policy.yaml`, generator trafik normal, 4 kartu + `pol05_forbidden`, harness |
| Rheza | rheza, RhezaPramudita | 7 + 1 = 8 | Suricata, pcap ring, NetFlow, POL-07 `sensor_health`, replay, uji beban S4 |
| Arfa | AkuGantengTenan | 7 | threat intel + POL-06, triage note, dashboard Grafana |

Jumlah commit tidak mengukur bobot pekerjaan (ukuran commit berbeda-beda). Perbaikan P1–P6 ditemukan dan diuji saat fase 4 dengan bantuan
Claude Code (branch lokal `fase4`), lalu dimasukkan ke `dev` dan dipasang oleh Sabil (5 commit 518aa27..ce37e73 atas nama crosss78). Kode yang
diubah tetap milik bagian masing-masing (bab 5); 5 commit itu tidak berarti Sabil pemilik kode tersebut.

### B. Cara menjalankan dan menguji ulang

```bash
# VM-lab, dari clone repo
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python -m pytest -q
# (di VM-lab ensurepip tidak ada; dipakai venv --without-pip + wheel pip dari paket python3-pip-whl, tanpa apt upgrade)
sudo /opt/nfw/lab/cek-namespace.sh            # tidak boleh ada TERTINGGAL
cd ~ && sudo /opt/nfw/lab/lab-test.sh         # 5 PASS
# kartu (satu per satu, host berbeda, jeda >= 3 menit)
sudo scenarios/beaconing.sh --host office
sudo scenarios/dns_smuggling.sh --host office2
sudo scenarios/night_upload.sh --host office3
sudo scenarios/new_device.sh
sudo scenarios/pol05_forbidden.sh all
# ekspor alert dan harness
uji/tools/ekspor-alert.sh <mulai ISO UTC> now alerts.jsonl
.venv/bin/python tests/harness.py --since <mulai ISO UTC> --alerts alerts.jsonl --out hasil.md
.venv/bin/python tools/validate_alerts.py --final alerts.jsonl
# uji ulang offline engine (simulasi runner atas log Zeek di disk)
.venv/bin/python uji/tools/sim_runner.py --logs /var/log/zeek/archive/conn.<jam>.log ... /var/log/zeek/current \
    --start <ISO UTC> --end <ISO UTC> [--lookback 300|900] [--policy policy.yaml] --out sim.jsonl
```

### C. Daftar file bukti (`uji/bukti/`)

Format `.txt`: perintah persis, output persis, jam UTC mulai/selesai (`uji/tools/rec.sh`). `.jsonl`: ekspor alert Loki atau keluaran simulasi. `.md`: laporan harness/analisis.

| Kelompok | File |
|---|---|
| T0 prasyarat | `T0-prasyarat.txt` |
| T1 FP trafik normal (live 2 jam) | `T1-alerts.jsonl`, `T1-analisis.md`, `T1-fp-normal.txt`, `T1-harness.md`, `T1-policy-tanpa-allowlist.yaml`, `T1-sim-tanpa-allowlist.jsonl`, `T1-sim-tanpa-allowlist.jsonl.deteksi.tsv` |
| T1b data jam kerja offline | `T1b-daftar-log.txt`, `T1b-offline-siang.txt`, `T1b-sim-alerts.jsonl`, `T1b-sim-alerts.jsonl.deteksi.tsv` |
| T2 kartu serangan | `T2-alerts.jsonl`, `T2-harness-awal.md`, `T2-harness-run.txt`, `T2-harness.md`, `T2a-beaconing.txt`, `T2b-dns-smuggling.txt`, `T2c-night-upload.txt`, `T2d-new-device.txt`, `T2e-alerts-awal.jsonl`, `T2e-pol05-forbidden.txt` |
| T3 batas jendela deteksi | `T3-alerts.jsonl`, `T3-beacon-lambat.txt`, `T3-harness.md`, `T3-poller.txt`, `T3-sim-546451c-lookback300.jsonl`, `T3-sim-546451c-lookback300.jsonl.deteksi.tsv`, `T3-sim-fase4-lookback-policy.jsonl`, `T3-sim-fase4-lookback-policy.jsonl.deteksi.tsv`, `T3-zeek-beacon.jsonl` |
| T4 POL-07 kondisi gagal | `T4-s1-suricata.txt`, `T4-s2-zeek.txt`, `T4-s3-ambang.txt` |
| T5 lingkaran respon | `T5-alert-blok_alur.json`, `T5-alert-blok_ip.json`, `T5-alert-karantina.json`, `T5-alert-sinkhole.json`, `T5-alerts.jsonl`, `T5-blok_alur.txt`, `T5-blok_ip.txt`, `T5-harness-catatan.md`, `T5-harness.md`, `T5-jejak-loki-daftar.txt`, `T5-jejak-zeek.txt`, `T5-karantina-colok.txt`, `T5-karantina-perangkat.json`, `T5-karantina.txt`, `T5-sinkhole.txt` |
| T6 mode enforce | `T6-alerts.jsonl`, `T6-enforce.txt`, `T6-harness.md` |
| T7 pemulihan akhir | `T7-pemulihan.txt` |
| validasi simulator vs runner asli | `SIM-validasi.jsonl`, `SIM-validasi.jsonl.deteksi.tsv`, `SIM-validasi.txt` |
| P2 triage conn_states | `P2-triage-conn-states.txt` |
| P4 baseline POL-01 | `P4-daftar-log.txt`, `P4-pol01-baseline.txt`, `P4-sim-sebelum.jsonl`, `P4-sim-sebelum.jsonl.deteksi.tsv`, `P4-sim-sesudah.jsonl`, `P4-sim-sesudah.jsonl.deteksi.tsv` |
| P5 lookback / CV | `P5-T1b-lookback900.jsonl`, `P5-T1b-lookback900.jsonl.deteksi.tsv`, `P5-cv-evaluasi.txt`, `P5-lookback.txt`, `P5-policy-cv0.1.yaml`, `P5-policy-cv0.15.yaml`, `P5-sim3d-lb900-cv0.1.jsonl`, `P5-sim3d-lb900-cv0.1.jsonl.deteksi.tsv`, `P5-sim3d-lb900-cv0.15.jsonl`, `P5-sim3d-lb900-cv0.15.jsonl.deteksi.tsv`, `P5-sim3d-lookback900.jsonl`, `P5-sim3d-lookback900.jsonl.deteksi.tsv` |
| P6 gabungan P5+P6 | `P6-T1b-gabungan.jsonl`, `P6-T1b-gabungan.jsonl.deteksi.tsv`, `P6-gabungan.txt`, `P6-sim3d-gabungan.jsonl`, `P6-sim3d-gabungan.jsonl.deteksi.tsv` |
| semua alert fase 4 + validator | `SEMUA-alerts.jsonl`, `SEMUA-validasi.txt` |
| R0 prasyarat fase 4b | `R0-prasyarat.txt` |
| R1 lima kartu ulang | `R1a-beaconing.txt`, `R1b-dns-smuggling.txt`, `R1c-night-upload.txt`, `R1d-new-device.txt`, `R1e-pol05-forbidden.txt`, `R1-alerts.jsonl`, `R1-harness.md`, `R1-harness-run.txt` |
| R2 beacon lambat ulang | `R2-beacon-lambat.txt`, `R2-alerts.jsonl`, `R2-harness.md` |
| R1/R2 latensi | `R-poller.txt` |
| R3 isi alert | `R3-isi-alert.txt`, `R3-pol01-baseline.txt`, `R3-loki-limit.txt` |
| R4 alert palsu | `R4-fp.txt`, `R4-alerts.jsonl`, `R4-harness.md`, `R4-validasi.txt`, `R4-sim-dev.jsonl`, `R4-sim-dev.jsonl.deteksi.tsv`, `R4-sim-tanpa-allowlist.jsonl`, `R4-sim-tanpa-allowlist.jsonl.deteksi.tsv`, `R4-policy-tanpa-allowlist-cv0.15.yaml` |
| R5 pemulihan | `R5-pemulihan.txt` |

Catatan ringkas proses: `uji/PROGRESS.md` (status dan jam tiap uji, termasuk fase 4b), `uji/PERUBAHAN.md` (rincian P1–P6 dan temuan F1–F3). Alat uji: `uji/tools/` (fase 4b menambah `r3_dobel.py`, `r3_pol01_riwayat.py`, `r4_cv_scan.py`).

### D. Catatan penggunaan AI

Penggunaan AI diizinkan dosen. Pada fase 4, **Claude Code** (model Claude Opus 5.5) dipakai oleh Sabil di VM-lab untuk:
menjalankan uji T0–T7 sesuai rencana yang ditulis Sabil, mengumpulkan bukti mentah (`uji/bukti/`), melacak masalah, menulis perbaikan P1–P6 di branch lokal
`fase4`, membuat alat uji (`uji/tools/`: pencatat bukti, ekspor alert, poller Loki, simulator runner, skrip T4/T5), dan menyusun draf laporan ini.
Batasan yang diterapkan: tidak ada push ke GitHub, tidak ada perubahan ke layanan VM-mgmt, perbaikan engine/triage/policy diuji ulang offline,
tidak membaca file rahasia, keadaan lab dikembalikan setelah setiap uji. Pemasangan P1–P6 ke `dev` dan ke runner VM-mgmt (21:30 UTC) dilakukan
Sabil, bukan Claude Code; Claude Code kemudian menjalankan uji ulang R1–R5 (fase 4b) tanpa mengubah sistem. Semua perbaikan pada bagian anggota lain menunggu persetujuan pemiliknya.
Komponen sistem (bab 3) dibangun oleh anggota kelompok sesuai tabel kepemilikan; pemakaian AI oleh anggota di fase sebelumnya tidak tercatat di bahan ini (*).
