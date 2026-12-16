# Hasil harness Network Flow Watch

Dibuat: 2026-12-16 19:41:06Z (UTC). Alert dibaca: 5.

## Matriks per policy

| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |
|---|---|---|---|---|---|
| POL-01 | 0 | 0 | 0 | 1 | - |
| POL-02 | 0 | 0 | 0 | 1 | - |
| POL-03 | 0 | 0 | 0 | 0 | - |
| POL-04 | 0 | 0 | 0 | 0 | - |
| POL-05 | 0 | 0 | 4 | 0 | - |
| POL-06 | 0 | 0 | 1 | 0 | - |
| POL-07 | 0 | 0 | 0 | 0 | - |

## Tes skenario (serangan yang dipicu)

| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |
|---|---|---|---|---|---|---|---|---|

## Aktivitas sah mirip serangan (generator)

| Policy | Host | Jumlah kejadian | Hasil | Alert |
|---|---|---|---|---|
| POL-01 | data | 1 | **TN** | - |
| POL-02 | office3 | 240 | **TN** | - |

## Alert tanpa tes penyebab (FP, perlu triage)

| Alert | Policy | Src | Waktu |
|---|---|---|---|
| a-20261216-d3ff515e | POL-05 | 192.168.10.50 | 2026-12-16T17:44:35Z |
| a-20261216-023b4d2d | POL-05 | 192.168.10.50 | 2026-12-16T18:48:23Z |
| a-20261216-71f747af | POL-06 | 172.16.20.10 | 2026-12-16T18:48:25Z |
| a-20261216-1f8b1954 | POL-05 | 172.16.20.10 | 2026-12-16T18:48:25Z |
| a-20261216-50401e68 | POL-05 | 172.16.10.10 | 2026-12-16T18:48:26Z |

## Triage (syarat: a note per alert)

Alert tanpa triage: **0**

`validate_alerts.py --final`: LOLOS

```
5/5 alert lolos (mode final)
```
