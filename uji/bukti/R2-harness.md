# Hasil harness Network Flow Watch

Dibuat: 2026-12-16 22:27:49Z (UTC). Alert dibaca: 3.

## Matriks per policy

| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |
|---|---|---|---|---|---|
| POL-01 | 0 | 0 | 0 | 0 | - |
| POL-02 | 1 | 0 | 0 | 1 | 540 / 540 |
| POL-03 | 0 | 0 | 0 | 0 | - |
| POL-04 | 0 | 0 | 0 | 0 | - |
| POL-05 | 0 | 0 | 0 | 0 | - |
| POL-06 | 1 | 0 | 0 | 0 | - |
| POL-07 | 0 | 0 | 0 | 0 | - |

## Tes skenario (serangan yang dipicu)

| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |
|---|---|---|---|---|---|---|---|---|
| T-POL02-20261216T220634Z | POL-02 | beaconing | office2 | **TP** | a-20261216-1b21d3cc | high | 540 | 0 |

## Deteksi sekunder POL-06 (kartu menyentuh indikator threat intel lab)

Dihitung di baris POL-06 matriks. FN di sini bisa juga akibat cooldown 10 menit (policy+src+dst).

| ID tes | Kartu | Tujuan | Alert POL-06 |
|---|---|---|---|
| T-POL02-20261216T220634Z | beaconing | 203.0.113.66:80 | a-20261216-d947a062, a-20261216-3b5cdc6a |

## Aktivitas sah mirip serangan (generator)

| Policy | Host | Jumlah kejadian | Hasil | Alert |
|---|---|---|---|---|
| POL-02 | office3 | 44 | **TN** | - |

## Triage (syarat: a note per alert)

Alert tanpa triage: **0**

`validate_alerts.py --final`: LOLOS

```
3/3 alert lolos (mode final)
```
