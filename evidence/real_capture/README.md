# Real-capture evidence (v2.3)

Regenerated on 2026-12-04 by one run of `verify_real_pcap.sh` (which also runs `tool/portproof.py`) on the published
exercise capture `2026-11-10-traffic-analysis-exercise.pcap`
(SHA-256 b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533). The capture itself is not committed;
download it from malware-traffic-analysis.net. Tools: tshark 4.2.2, Suricata 7.0.3, Python 3.12 + scapy.

| File | What it holds |
|---|---|
| `verify_run.log` | The complete output of that run, steps 0–8 |
| `sha256.txt` | Sample identity |
| `c2_requests.tsv` | Every C2 POST: epoch, frame.len, tcp.len, Content-Length, method, URI |
| `suricata_alerts.jsonl` | All 258 alerts from `detection/lucky_turkey.rules`, all on attacker traffic |
| `portproof.md` / `portproof.json` | Triage after the v2.3 JA4 work: three servers flagged (C2, delivery, python.org as a non-browser download); `tls_clients` holds the JA4 of every TLS flow |
| `scope_checks.txt` | The basis for the incident report's scope numbers: C2 upload (36,172 B frames / 29,248 B TCP payload / 4,748 B bodies), largest uploads, internal hosts, LDAP before/after, DRSUAPI calls by operation, DCSync = 0 |

To reproduce: `./verify_real_pcap.sh /path/to/2026-11-10-traffic-analysis-exercise.pcap` and
`REAL_PCAP=/path/to/...pcap python3 -I tests/test_portproof.py` (27 checks + 5 on the real capture).
