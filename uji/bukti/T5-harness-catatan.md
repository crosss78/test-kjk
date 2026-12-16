# Catatan harness jendela T5 (20:31–20:41Z): 8 alert "tanpa tes penyebab"

Harness hanya mengenal tes dari run log skrip kartu. Delapan alert berikut berasal dari uji manual yang tercatat di bukti lain,
jadi **bukan FP trafik normal**. Pencocokan memakai jam, host, dan tujuan.

| Alert | ts (UTC) | Policy | Alur | Penyebab | Bukti |
|---|---|---|---|---|---|
| a-20261216-4b70593f | 20:31:23 | POL-05 high | office -> 172.16.20.10:5432 | percobaan SEBELUM blokir, T5 blok_alur (SF) | T5-blok_alur.txt 20:31:23, T5-jejak-zeek.txt |
| a-20261216-1fd026e9 | 20:31:49 | POL-06 | office -> 203.0.113.66 (3 koneksi :80) | percobaan sebelum/uji/saat, T5 blok_ip | T5-blok_ip.txt 20:31:44–20:31:57 |
| a-20261216-c3f3fae3 | 20:32:05 | POL-06 | resolver 172.16.10.53 -> 203.0.113.66 | sisi resolver dari `dig ...evil.test`, T5 sinkhole (Zeek mencatat dua sisi) | T5-sinkhole.txt, T5-jejak-zeek.txt |
| a-20261216-3a9f2d4c | 20:32:05 | POL-06 | office2 -> resolver (domain evil.test) | `dig ...evil.test`, T5 sinkhole | T5-sinkhole.txt |
| a-20261216-7ff7f824 | 20:33:46 | POL-05 high | office -> 172.16.10.10:9000 | lab-test T1 (port uji dibuka sementara oleh lab-test, baris 33–37) | T6-enforce.txt 20:33:45 |
| a-20261216-39a8cf5a | 20:33:48 | POL-05 high | data -> 203.0.113.66:9001 | lab-test T2 (dibuka sementara) | T6-enforce.txt 20:33:45 |
| a-20261216-2bb75103 | 20:33:48 | POL-06 | data -> 203.0.113.66 | lab-test T2 (tujuan = IP feed lab) | T6-enforce.txt 20:33:45 |
| a-20261216-3eed8612 | 20:33:49 | POL-05 medium | dmz -> office:22 (S0) | lab-test T3 (koneksi sengaja diblok) | T6-enforce.txt 20:33:45 |

Pola yang sama muncul pada lab-test T0 (18:48Z): POL-05 x3 + POL-06 x1 (T0-prasyarat.txt, T1-analisis.md).
Hasil yang dihitung: POL-04 TP (kartu new_device untuk karantina), lookalike POL-01/02/03 TN, 0 alert tanpa triage, validator 9/9.
