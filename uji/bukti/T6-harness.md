# Hasil harness Network Flow Watch

Dibuat: 2026-12-16 20:43:00Z (UTC). Alert dibaca: 3.

## Matriks per policy

| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |
|---|---|---|---|---|---|
| POL-01 | 0 | 0 | 0 | 0 | - |
| POL-02 | 0 | 0 | 0 | 1 | - |
| POL-03 | 0 | 0 | 0 | 0 | - |
| POL-04 | 0 | 0 | 0 | 0 | - |
| POL-05 | 3 | 0 | 0 | 0 | 0 / 0 |
| POL-06 | 0 | 1 | 0 | 0 | - |
| POL-07 | 0 | 0 | 0 | 0 | - |

## Tes skenario (serangan yang dipicu)

| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |
|---|---|---|---|---|---|---|---|---|
| T-POL05-20261216T204134Z | POL-05 | forbidden_flow | office | **TP** | a-20261216-44c910fe | medium | 0 | 0 |
| T-POL05-20261216T204140Z | POL-05 | forbidden_flow | office | **TP** | a-20261216-2755ffc6 | medium | 0 | 0 |
| T-POL05-20261216T204144Z | POL-05 | forbidden_flow | data | **TP** | a-20261216-22c63aa3 | medium | 0 | 0 |

## Deteksi sekunder POL-06 (kartu menyentuh indikator threat intel lab)

Dihitung di baris POL-06 matriks. FN di sini bisa juga akibat cooldown 10 menit (policy+src+dst).

| ID tes | Kartu | Tujuan | Alert POL-06 |
|---|---|---|---|
| T-POL05-20261216T204140Z | forbidden_flow | 203.0.113.66:53 | **tidak ada** |

## Aktivitas sah mirip serangan (generator)

| Policy | Host | Jumlah kejadian | Hasil | Alert |
|---|---|---|---|---|
| POL-02 | office3 | 3 | **TN** | - |

## Triage (syarat: a note per alert)

Alert tanpa triage: **0**

`validate_alerts.py --final`: LOLOS

```
7/7 alert lolos (mode final)
```
