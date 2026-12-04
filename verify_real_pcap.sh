#!/usr/bin/env bash
# Re-check every number the v2 report marks as OPEN, on the real capture, in one run.
# Usage: ./verify_real_pcap.sh /path/to/2026-11-10-traffic-analysis-exercise.pcap
# Needs: tshark, suricata (7.x), python3 + scapy. Read-only: contacts no host.
set -euo pipefail
PCAP="${1:?give the path to the .pcap}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${2:-$HERE/verify_out}"
mkdir -p "$OUT"
C2=93.152.209.36

echo "== 0. Sample identity (expect b52bd2a4...b61533)"
sha256sum "$PCAP" | tee "$OUT/sha256.txt"

echo "== 1. C2 request sizes: TCP payload vs Content-Length vs body (settles 252 vs ~280 vs 36,172)"
tshark -r "$PCAP" -Y "ip.dst==$C2 && http.request" -T fields -e frame.time_epoch -e frame.len -e tcp.len \
  -e http.content_length -e http.request.method -e http.request.uri 2>/dev/null > "$OUT/c2_requests.tsv"
python3 -I - "$OUT/c2_requests.tsv" <<'EOF'
import sys, collections
rows=[l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip()]
print("POSTs:", len(rows))
for i,name in ((1,"frame.len"),(2,"tcp.len (HTTP header+body)"),(3,"Content-Length (body only)")):
    c=collections.Counter(r[i] for r in rows); print(f"  {name}: most common {c.most_common(3)}  sum={sum(int(r[i] or 0) for r in rows):,}")
EOF
tshark -r "$PCAP" -q -z conv,tcp -Y "ip.addr==$C2" 2>/dev/null | tee "$OUT/c2_conv.txt" | sed -n '1,12p'

echo "== 2. SMB counts (settles 948 vs 549)"
for f in "smb2" "smb || smb2" "tcp.port==445" "tcp.port==445 && tcp.len>0" "ntlmssp"; do
  printf '  %-32s %s\n' "$f" "$(tshark -r "$PCAP" -Y "$f" 2>/dev/null | wc -l)"; done

echo "== 3. DNS -> first SYN gap for the C2 (report says 1.6 s)"
tshark -r "$PCAP" -Y 'dns.qry.name=="dasiiiitt.com" && dns.flags.response==1' -T fields -e frame.time_epoch 2>/dev/null | head -1 > "$OUT/dns_t"
tshark -r "$PCAP" -Y "ip.dst==$C2 && tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e frame.time_epoch 2>/dev/null | head -1 > "$OUT/syn_t"
python3 -I -c "a=float(open('$OUT/dns_t').read());b=float(open('$OUT/syn_t').read());print(f'  gap = {b-a:.3f} s')"

echo "== 4. Beacon interval distribution (POST to POST)"
python3 -I - "$OUT/c2_requests.tsv" <<'EOF'
import sys, statistics
t=sorted(float(l.split("\t")[0]) for l in open(sys.argv[1]) if l.strip())
g=[b-a for a,b in zip(t,t[1:]) if b-a>=2]
print(f"  steady gaps n={len(g)} median={statistics.median(g):.2f}s min={min(g):.2f} max={max(g):.2f} cv={statistics.pstdev(g)/statistics.fmean(g):.4f}")
EOF

echo "== 5. Suricata rules (expect: 1000001=125, 1000003=2, 1000002/1000004 >=1, 1000010 >=1, 1000011 >=1, 1000012=125)"
rm -rf "$OUT/suricata"; mkdir -p "$OUT/suricata"
suricata -r "$PCAP" -S "$HERE/detection/lucky_turkey.rules" -l "$OUT/suricata" -k none >/dev/null 2>&1 || true
grep -E "rules successfully loaded" "$OUT/suricata/suricata.log" || true
python3 -I - "$OUT/suricata/eve.json" <<'EOF'
import sys, json, collections
c=collections.Counter(); hosts=collections.defaultdict(set)
for l in open(sys.argv[1]):
    e=json.loads(l)
    if e.get("event_type")=="alert":
        s=e["alert"]["signature_id"]; c[s]+=1; hosts[s].add(e["dest_ip"] if e["src_ip"].startswith("10.") else e["src_ip"])
for s in sorted(c): print(f"  sid {s}: {c[s]} alerts  servers={sorted(hosts[s])}")
EOF

echo "== 6. portproof (IOC-free triage)"
python3 -I "$HERE/tool/portproof.py" "$PCAP" --json "$OUT/portproof.json" --md "$OUT/portproof.md" | sed -n '1,25p'

echo "== 7. Wireshark expert: unencrypted HTTP on an encrypted port (expect 127 packets, all to/from $C2)"
tshark -2 -r "$PCAP" -Y '_ws.expert.message contains "Unencrypted HTTP"' -T fields -e ip.src -e ip.dst 2>/dev/null | sort | uniq -c

echo "== 8. Scope checks behind the incident report (also saved to $OUT/scope_checks.txt)"
H=10.11.10.147
T0=$(tshark -r "$PCAP" -Y "ip.dst==$C2 && tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e frame.time_relative 2>/dev/null | head -1)
{
echo "C2 channel opens at relative time ${T0} s (first SYN to $C2)"
echo "-- Upload to the C2 (incident report: 'about 29 KB'; PCAP report: 36,172 B)"
tshark -r "$PCAP" -Y "ip.src==$H && ip.dst==$C2" -T fields -e frame.len 2>/dev/null | awk '{s+=$1;n++} END{print "  frame bytes, all client->C2 packets:   "s" B in "n" packets"}'
tshark -r "$PCAP" -Y "ip.src==$H && ip.dst==$C2 && tcp.len>0" -T fields -e tcp.len 2>/dev/null | awk '{s+=$1;n++} END{print "  TCP payload (HTTP requests):          "s" B in "n" segments"}'
tshark -r "$PCAP" -Y "ip.dst==$C2 && http.request" -T fields -e http.content_length 2>/dev/null | awk '{s+=$1;n++} END{print "  HTTP request bodies (Content-Length):  "s" B in "n" requests"}'
echo "-- Largest uploads from the host (frame bytes), with SNI"
tshark -r "$PCAP" -Y "ip.src==$H && !(ip.dst==10.11.10.0/24)" -T fields -e ip.dst -e frame.len 2>/dev/null | awk '{s[$1]+=$2} END{for(k in s) print s[k], k}' | sort -rn | head -6 | while read b ip; do
  n=$(tshark -r "$PCAP" -Y "ip.dst==$ip && tls.handshake.type==1" -T fields -e tls.handshake.extensions_server_name 2>/dev/null | sort -u | head -1)
  echo "  $b B  $ip  ${n:-(no TLS SNI)}"; done
echo "-- Internal machines seen as IP source"
tshark -r "$PCAP" -T fields -e ip.src 2>/dev/null | grep "^10\.11\.10\." | sort | uniq -c | sed 's/^/  /'
echo "-- LDAP searchRequests from the host, before / after the C2 start"
tshark -r "$PCAP" -Y "ldap.protocolOp==3 && ip.src==$H" -T fields -e frame.time_relative 2>/dev/null | awk -v t="$T0" '{if($1<t)b++; else a++} END{print "  before: "b+0"  after: "a+0}'
echo "-- DRSUAPI calls from the host by opnum (0 DsBind, 1 DsUnbind, 3 DsGetNCChanges = DCSync, 12 DsCrackNames, 13 DsWriteAccountSpn, 30 DsReadNgcKey)"
tshark -r "$PCAP" -Y "drsuapi && ip.src==$H" -T fields -e drsuapi.opnum -e frame.time_relative 2>/dev/null | awk -v t="$T0" '{k=$1; if($2<t)b[k]++; else a[k]++; all[k]=1} END{for(k in all) print "  opnum "k": before "b[k]+0", after "a[k]+0}' | sort -t' ' -k3n
echo "  DsGetNCChanges (opnum 3) anywhere in the capture: $(tshark -r "$PCAP" -Y 'drsuapi.opnum==3' 2>/dev/null | wc -l)"
} | tee "$OUT/scope_checks.txt"

echo "Done. Everything is in $OUT"
