# Pencatat bukti: source file ini, lalu `rec <perintah...>` menulis perintah persis, jam UTC, output, dan rc.
# Pemakaian: BUKTI=uji/bukti/T0-prasyarat.txt; source uji/tools/rec.sh; rec systemctl is-active alloy
rec() {
  local t0 rc
  t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  { echo "### [$t0] \$ $*"; } >> "$BUKTI"
  bash -c "$*" >> "$BUKTI" 2>&1; rc=$?
  echo "[rc=$rc selesai $(date -u +%Y-%m-%dT%H:%M:%SZ)]" >> "$BUKTI"; echo >> "$BUKTI"
  return $rc
}
