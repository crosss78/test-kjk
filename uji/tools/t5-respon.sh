#!/usr/bin/env bash
# T5 lingkaran respon dengan ALERT ASLI. Pakai: t5-respon.sh blok_alur|blok_ip|sinkhole|karantina
# Blokir SELALU dicabut di akhir (trap) bila masih applied.
set -u
cd ~/fpk-uji; source uji/tools/rec.sh
J=$1; ALERT=uji/bukti/T5-alert-$J.json; BUKTI=uji/bukti/T5-$J.txt; : > "$BUKTI"
AID=$(jq -r .id "$ALERT")
case $J in
  blok_alur) COBA="sudo ip netns exec office timeout 4 bash -c '</dev/tcp/172.16.20.10/5432' && echo 'office->172.16.20.10:5432 TERSAMBUNG' || echo 'office->172.16.20.10:5432 GAGAL'" ;;
  blok_ip)   COBA="sudo ip netns exec office curl -s -o /dev/null --max-time 5 -w 'office->203.0.113.66:80 http=%{http_code}\n' http://203.0.113.66/ || echo 'office->203.0.113.66:80 GAGAL'" ;;
  sinkhole)  COBA="sudo ip netns exec office2 dig @172.16.10.53 +time=2 +tries=1 t5uji\$(date +%s).evil.test A | grep -E 'status:|^t5uji' " ;;
  karantina) COBA="sudo ip netns exec dev-\$(jq -r .name uji/bukti/T5-karantina-perangkat.json) ping -c 2 -W 1 192.168.10.1 | tail -2" ;;
esac
cabut_kalau_perlu() {
  if sudo nfw-respon daftar | grep "^$AID" | grep -q applied; then
    rec "sudo nfw-respon cabut $AID --oleh sabil  # pengaman trap"
  fi
}
trap cabut_kalau_perlu EXIT
rec "jq -c '{id,ts,policy_id,src_ip,dst_ip,decision:.triage.decision,priority:.triage.priority}' $ALERT"
rec "$COBA  # SEBELUM blokir"
rec "sudo nfw-respon usul $ALERT"
rec "sudo nfw-respon daftar | grep $AID"
rec "sudo nfw-respon setujui $AID --oleh sabil --durasi 10m"
rec "sudo nfw-respon uji $AID"
rec "$COBA  # SAAT diblok"
rec "sudo nfw-respon cabut $AID --oleh sabil"
sleep 3   # resolver di-restart saat sinkhole dicabut
rec "$COBA  # SETELAH dicabut"
rec "sudo nfw-respon daftar | grep $AID"
