# Hasil harness Network Flow Watch

Dibuat: 2026-12-16 22:31:12Z (UTC). Alert dibaca: 16.

## Matriks per policy

| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |
|---|---|---|---|---|---|
| POL-01 | 1 | 0 | 0 | 0 | 0 / 0 |
| POL-02 | 2 | 0 | 0 | 1 | 111 / 540 |
| POL-03 | 1 | 0 | 0 | 0 | 0 / 0 |
| POL-04 | 1 | 0 | 0 | 0 | 1 / 1 |
| POL-05 | 3 | 0 | 0 | 0 | 0 / 0 |
| POL-06 | 5 | 0 | 0 | 0 | - |
| POL-07 | 0 | 0 | 0 | 0 | - |

## Tes skenario (serangan yang dipicu)

| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |
|---|---|---|---|---|---|---|---|---|
| T-POL02-20261216T214010Z | POL-02 | beaconing | office | **TP** | a-20261216-1b3fada3 | high | 111 | 0 |
| T-POL03-20261216T214459Z | POL-03 | dns_smuggling | office2 | **TP** | a-20261216-25b20988 | high | 0 | 1 |
| T-POL01-20261216T214950Z | POL-01 | night_upload | office3 | **TP** | a-20261216-11361302 | high | 0 | 0 |
| T-POL04-20261216T215214Z | POL-04 | new_device | dev215214 | **TP** | a-20261216-45f41fb7 | medium | 1 | 0 |
| T-POL05-20261216T215612Z | POL-05 | forbidden_flow | office | **TP** | a-20261216-29db6284 | high | 0 | 0 |
| T-POL05-20261216T215614Z | POL-05 | forbidden_flow | office | **TP** | a-20261216-3a520fb4 | high | 0 | 0 |
| T-POL05-20261216T215616Z | POL-05 | forbidden_flow | data | **TP** | a-20261216-b3f0ecca | high | 0 | 0 |
| T-POL02-20261216T220634Z | POL-02 | beaconing | office2 | **TP** | a-20261216-1b21d3cc | high | 540 | 0 |

## Deteksi sekunder POL-06 (kartu menyentuh indikator threat intel lab)

Dihitung di baris POL-06 matriks. FN di sini bisa juga akibat cooldown 10 menit (policy+src+dst).

| ID tes | Kartu | Tujuan | Alert POL-06 |
|---|---|---|---|
| T-POL02-20261216T214010Z | beaconing | 203.0.113.66:80 | a-20261216-b3aae786 |
| T-POL03-20261216T214459Z | dns_smuggling | 172.16.10.53:53 | a-20261216-a67ef923, a-20261216-285cbd90 |
| T-POL01-20261216T214950Z | night_upload | 203.0.113.66:80 | a-20261216-c2a45921 |
| T-POL05-20261216T215614Z | forbidden_flow | 203.0.113.66:53 | a-20261216-885d8bc7 |
| T-POL02-20261216T220634Z | beaconing | 203.0.113.66:80 | a-20261216-d947a062, a-20261216-3b5cdc6a |

## Aktivitas sah mirip serangan (generator)

| Policy | Host | Jumlah kejadian | Hasil | Alert |
|---|---|---|---|---|
| POL-02 | office3 | 122 | **TN** | - |

## Triage (syarat: a note per alert)

Alert tanpa triage: **0**

`validate_alerts.py --final`: LOLOS

```
16/16 alert lolos (mode final)
```
