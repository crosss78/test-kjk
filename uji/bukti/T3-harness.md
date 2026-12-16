# Hasil harness Network Flow Watch

Dibuat: 2026-12-16 20:31:16Z (UTC). Alert dibaca: 4.

## Matriks per policy

| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |
|---|---|---|---|---|---|
| POL-01 | 0 | 0 | 0 | 0 | - |
| POL-02 | 0 | 1 | 0 | 1 | - |
| POL-03 | 0 | 0 | 0 | 0 | - |
| POL-04 | 0 | 0 | 0 | 0 | - |
| POL-05 | 0 | 0 | 0 | 0 | - |
| POL-06 | 1 | 0 | 0 | 0 | - |
| POL-07 | 0 | 0 | 2 | 0 | - |

## Tes skenario (serangan yang dipicu)

| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |
|---|---|---|---|---|---|---|---|---|
| T-POL02-20261216T201007Z | POL-02 | beaconing | office2 | **FN** | - | - | - | 0 |

## Deteksi sekunder POL-06 (kartu menyentuh indikator threat intel lab)

Dihitung di baris POL-06 matriks. FN di sini bisa juga akibat cooldown 10 menit (policy+src+dst).

| ID tes | Kartu | Tujuan | Alert POL-06 |
|---|---|---|---|
| T-POL02-20261216T201007Z | beaconing | 203.0.113.66:80 | a-20261216-668e6910, a-20261216-6b140764 |

## Aktivitas sah mirip serangan (generator)

| Policy | Host | Jumlah kejadian | Hasil | Alert |
|---|---|---|---|---|
| POL-02 | office3 | 43 | **TN** | - |

## Alert tanpa tes penyebab (FP, perlu triage)

| Alert | Policy | Src | Waktu |
|---|---|---|---|
| a-20261216-94e74f3b | POL-07 | None | 2026-12-16T20:25:06Z |
| a-20261216-e487f451 | POL-07 | None | 2026-12-16T20:27:25Z |

## Triage (syarat: a note per alert)

Alert tanpa triage: **0**

`validate_alerts.py --final`: LOLOS

```
4/4 alert lolos (mode final)
```
