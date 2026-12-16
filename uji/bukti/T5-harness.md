# Hasil harness Network Flow Watch

Dibuat: 2026-12-16 20:44:22Z (UTC). Alert dibaca: 9.

## Matriks per policy

| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |
|---|---|---|---|---|---|
| POL-01 | 0 | 0 | 0 | 1 | - |
| POL-02 | 0 | 0 | 0 | 1 | - |
| POL-03 | 0 | 0 | 0 | 1 | - |
| POL-04 | 1 | 0 | 0 | 0 | 1 / 1 |
| POL-05 | 0 | 0 | 4 | 0 | - |
| POL-06 | 0 | 0 | 4 | 0 | - |
| POL-07 | 0 | 0 | 0 | 0 | - |

## Tes skenario (serangan yang dipicu)

| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |
|---|---|---|---|---|---|---|---|---|
| T-POL04-20261216T203210Z | POL-04 | new_device | t5kar | **TP** | a-20261216-6e79ddae | medium | 1 | 0 |

## Aktivitas sah mirip serangan (generator)

| Policy | Host | Jumlah kejadian | Hasil | Alert |
|---|---|---|---|---|
| POL-01 | data | 1 | **TN** | - |
| POL-02 | office3 | 20 | **TN** | - |
| POL-03 | office3 | 1 | **TN** | - |

## Alert tanpa tes penyebab (FP, perlu triage)

| Alert | Policy | Src | Waktu |
|---|---|---|---|
| a-20261216-4b70593f | POL-05 | 192.168.10.50 | 2026-12-16T20:31:23Z |
| a-20261216-1fd026e9 | POL-06 | 192.168.10.50 | 2026-12-16T20:31:49Z |
| a-20261216-c3f3fae3 | POL-06 | 172.16.10.53 | 2026-12-16T20:32:05Z |
| a-20261216-3a9f2d4c | POL-06 | 192.168.10.51 | 2026-12-16T20:32:05Z |
| a-20261216-7ff7f824 | POL-05 | 192.168.10.50 | 2026-12-16T20:33:46Z |
| a-20261216-2bb75103 | POL-06 | 172.16.20.10 | 2026-12-16T20:33:48Z |
| a-20261216-39a8cf5a | POL-05 | 172.16.20.10 | 2026-12-16T20:33:48Z |
| a-20261216-3eed8612 | POL-05 | 172.16.10.10 | 2026-12-16T20:33:49Z |

## Triage (syarat: a note per alert)

Alert tanpa triage: **0**

`validate_alerts.py --final`: LOLOS

```
9/9 alert lolos (mode final)
```
