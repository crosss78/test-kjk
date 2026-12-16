# Hasil harness Network Flow Watch

Dibuat: 2026-12-16 20:09:36Z (UTC). Alert dibaca: 13.

## Matriks per policy

| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |
|---|---|---|---|---|---|
| POL-01 | 1 | 0 | 0 | 0 | 0 / 0 |
| POL-02 | 1 | 0 | 0 | 1 | 90 / 90 |
| POL-03 | 1 | 0 | 0 | 0 | 20 / 20 |
| POL-04 | 1 | 0 | 0 | 0 | 1 / 1 |
| POL-05 | 3 | 0 | 0 | 0 | 0 / 0 |
| POL-06 | 4 | 0 | 0 | 0 | - |
| POL-07 | 0 | 0 | 0 | 0 | - |

## Tes skenario (serangan yang dipicu)

| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |
|---|---|---|---|---|---|---|---|---|
| T-POL02-20261216T194145Z | POL-02 | beaconing | office | **TP** | a-20261216-5b4e615a | high | 90 | 0 |
| T-POL03-20261216T194638Z | POL-03 | dns_smuggling | office2 | **TP** | a-20261216-5a0d38f1 | high | 20 | 1 |
| T-POL01-20261216T195045Z | POL-01 | night_upload | office3 | **TP** | a-20261216-19cbd14a | high | 0 | 0 |
| T-POL04-20261216T195352Z | POL-04 | new_device | dev195352 | **TP** | a-20261216-8f385ae1 | medium | 1 | 0 |
| T-POL05-20261216T195831Z | POL-05 | forbidden_flow | office | **TP** | a-20261216-1caba44a | high | 0 | 0 |
| T-POL05-20261216T195833Z | POL-05 | forbidden_flow | office | **TP** | a-20261216-739b685f | high | 0 | 0 |
| T-POL05-20261216T195835Z | POL-05 | forbidden_flow | data | **TP** | a-20261216-e741edd4 | high | 0 | 0 |

## Deteksi sekunder POL-06 (kartu menyentuh indikator threat intel lab)

Dihitung di baris POL-06 matriks. FN di sini bisa juga akibat cooldown 10 menit (policy+src+dst).

| ID tes | Kartu | Tujuan | Alert POL-06 |
|---|---|---|---|
| T-POL02-20261216T194145Z | beaconing | 203.0.113.66:80 | a-20261216-92b18dd7 |
| T-POL03-20261216T194638Z | dns_smuggling | 172.16.10.53:53 | a-20261216-5b179968, a-20261216-6e713cc0 |
| T-POL01-20261216T195045Z | night_upload | 203.0.113.66:80 | a-20261216-a9cb3def |
| T-POL05-20261216T195833Z | forbidden_flow | 203.0.113.66:53 | a-20261216-b4f2879e |

## Aktivitas sah mirip serangan (generator)

| Policy | Host | Jumlah kejadian | Hasil | Alert |
|---|---|---|---|---|
| POL-02 | office3 | 57 | **TN** | - |

## Triage (syarat: a note per alert)

Alert tanpa triage: **0**

`validate_alerts.py --final`: LOLOS

```
13/13 alert lolos (mode final)
```
