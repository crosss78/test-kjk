#!/usr/bin/env bash
# Catat kapan setiap alert engine PERTAMA KALI terlihat di Loki (latensi pipeline nyata).
# Pakai: poll-alert.sh <mulai ISO UTC> <durasi dtk> <file keluaran>
set -u
mulai=$(date -d "$1" +%s); selesai=$(( $(date +%s) + $2 )); out=$3
declare -A lihat
echo "# poller mulai $(date -u +%FT%TZ), alert ts >= $1, interval 5 dtk" >> "$out"
while [ "$(date +%s)" -lt "$selesai" ]; do
  now=$(date +%s)
  while IFS=$'\t' read -r id ts pol src dst sev; do
    [ -z "$id" ] && continue
    if [ -z "${lihat[$id]:-}" ]; then
      lihat[$id]=1
      printf '%s\tterlihat=%s\tts=%s\t%s\t%s -> %s\t%s\tlatensi_dtk=%s\n' "$id" "$(date -u -d @$now +%FT%TZ)" "$ts" "$pol" "$src" "$dst" "$sev" \
        "$(( now - $(date -d "$ts" +%s) ))" >> "$out"
    fi
  done < <(curl -s -G http://10.50.0.5:3100/loki/api/v1/query_range \
      --data-urlencode 'query={job="nfw-alert",source="engine"}' \
      --data-urlencode "start=${mulai}000000000" --data-urlencode "end=$(( now + 60 ))000000000" \
      --data-urlencode limit=5000 | jq -r '.data.result[].values[][1] | fromjson | [.id,.ts,.policy_id,.src_ip,(.dst_ip//"-"),.severity] | @tsv')
  sleep 5
done
echo "# poller selesai $(date -u +%FT%TZ)" >> "$out"
