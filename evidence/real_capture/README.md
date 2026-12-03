# Real-capture evidence (v2.2)

Produced by `verify_real_pcap.sh` and `tool/portproof.py` on the published exercise capture
(`2026-11-10-traffic-analysis-exercise.pcap`, SHA-256 b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533).
The capture itself is not committed; download it from malware-traffic-analysis.net.

- `sha256.txt` - sample identity
- `c2_requests.tsv` - every C2 POST: epoch, frame.len, tcp.len, Content-Length, method, URI (tshark)
- `suricata_alerts.jsonl` - all 258 alerts from detection/lucky_turkey.rules (Suricata 7.0.3, `suricata -r`)
- `portproof.md` / `portproof.json` - triage output after the v2.2 fixes: exactly two servers flagged
