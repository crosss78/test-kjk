#!/usr/bin/env bash
# Ekspor alert engine dari Loki (VM-mgmt) ke JSONL. Pakai: ekspor-alert.sh <mulai ISO UTC> <akhir ISO UTC|now> <file>
set -euo pipefail
s=$(date -d "$1" +%s); e=$([ "$2" = now ] && date +%s || date -d "$2" +%s)
curl -s -G http://10.50.0.5:3100/loki/api/v1/query_range \
  --data-urlencode 'query={job="nfw-alert",source="engine"}' \
  --data-urlencode "start=${s}000000000" --data-urlencode "end=${e}000000000" \
  --data-urlencode limit=5000 | jq -c '.data.result[].values[][1] | fromjson' | jq -sc 'sort_by(.ts)[]' > "$3"
echo "$(wc -l < "$3") alert -> $3 (rentang $1 .. $2, diambil $(date -u +%FT%TZ))"
