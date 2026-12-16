#!/usr/bin/env bash
# T4 POL-07 kondisi gagal, mengikuti sensor/health/TEST-PLAN.md (Rheza). Pakai: t4-skenario.sh suricata|zeek
# Pemulihan SELALU dijalankan (trap), walau langkah tengah gagal.
set -u
cd ~/fpk-uji; source uji/tools/rec.sh
case "$1" in
  suricata) UNIT=suricata-sensor; BUKTI=uji/bukti/T4-s1-suricata.txt ;;
  zeek)     UNIT=zeek-sensor;     BUKTI=uji/bukti/T4-s2-zeek.txt ;;
  *) echo "suricata|zeek"; exit 2 ;;
esac
: > "$BUKTI"
pulih() {
  rec "sudo systemctl start $UNIT; sleep 5; systemctl is-active $UNIT"
  rec "sudo python3 /opt/nfw/sensor/health/sensor_health.py"
  rec "systemctl is-active zeek-sensor suricata-sensor pcap-ring netflow-collector netflow-exporter alloy sensor-health.timer"
  rec "sudo /opt/nfw/lab/cek-namespace.sh | grep -c TERTINGGAL || true"
}
trap pulih EXIT
rec "sudo /opt/nfw/lab/cek-namespace.sh | grep -c TERTINGGAL || true; sudo python3 /opt/nfw/sensor/health/sensor_health.py"
if [ "$UNIT" = zeek-sensor ]; then
  rec "ls -la --time-style=+%H:%M:%S /var/log/nfw/pcap/ | tail -3"
fi
rec "sudo systemctl stop $UNIT; systemctl is-active $UNIT; date -u +%FT%TZ"
if [ "$UNIT" = zeek-sensor ]; then
  # kompensasi celah buta: pcap ring tetap merekam selama Zeek mati
  rec "systemctl is-active pcap-ring; sudo ip netns exec office curl -s -o /dev/null -w 'office->web http=%{http_code}\n' http://web/; sleep 2; f=\$(ls -t /var/log/nfw/pcap/ring.pcap* | head -1); sudo tcpdump -nn -r \$f 'host 192.168.10.50 and host 172.16.10.10 and tcp port 80' 2>/dev/null | tail -3"
fi
rec "sleep 75; sudo tail -n 2 /var/log/nfw/health-alerts.jsonl"
