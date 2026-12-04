# portproof

**A port is not a protocol.** `portproof` is a case study and a toolkit built from one real infection: a Windows host taken over by **NetSupport RAT**, whose command channel ran **plain, unencrypted HTTP on port 443** and checked in every 60 seconds for two hours. Any detection that trusted "443 = TLS" would have walked straight past it.

[![detections](https://github.com/rangarajusaivivek/portproof/actions/workflows/ci.yml/badge.svg)](https://github.com/rangarajusaivivek/portproof/actions/workflows/ci.yml)
![license](https://img.shields.io/badge/license-MIT-blue)

The source is the public malware-traffic-analysis.net exercise of 2026-11-10, "The Lucky Turkey". Every number in this repository was measured on that capture, and all five published exercise answers match. The detections were **executed** against the real traffic, not just written.

![The C2 check-in in Wireshark: plain HTTP on port 443, flagged by Wireshark's expert system](reports/screenshots/B-c2-post-plaintext-on-443.png)

*Wireshark 4.2.2 on the real capture: the RAT's check-in in plain text on port 443, flagged by Wireshark's own Expert Info.*

## What is here

| | |
|---|---|
| 📄 [Incident report](reports/incident-report.md) | The incident told for decision-makers: what happened, impact, response plan, recommendations, IOCs (NIST SP 800-61r3 structure) |
| 🔬 [Technical analysis](reports/pcap-analysis.md) ([PDF](reports/pcap-analysis.pdf)) | Packet-level investigation: infected host and user, delivery, C2, timeline, MITRE mapping, cross-check against the answer key, and every correction made along the way |
| 🖼️ [Screenshots](reports/screenshots/README.md) | 9 Wireshark 4.2.2 screenshots of the real capture, including Wireshark's own *"Unencrypted HTTP protocol detected over encrypted port"* flag |
| 🛡️ [`detection/lucky_turkey.rules`](detection/lucky_turkey.rules) | 7 Suricata 7 rules: 4 for this campaign, 3 behavioural (plain HTTP on 443, PowerShell User-Agent, NetSupport command body) |
| 🧰 [`tool/portproof.py`](tool/portproof.py) | IOC-free triage of a **PCAP or a folder of Zeek logs**: port/protocol mismatch, fixed and jittered beaconing, scripted User-Agents, non-standard HTTP framing, and **JA4 TLS client fingerprints** (bulk downloads by a non-browser client) |
| ✅ [`tests/`](tests/) | Synthetic fixtures with decoys, exact-count Suricata check, 27 regression checks (+5 on the real capture, including JA4 agreement with Wireshark), beacon-scoring Monte Carlo |
| 🧾 [`evidence/real_capture/`](evidence/real_capture/) | Output from the real capture: Suricata alerts, per-request C2 sizes, `portproof` triage |
| 🔁 [`verify_real_pcap.sh`](verify_real_pcap.sh) | Re-measures the report's numbers on the real capture in one command |

## Results on the real capture

**Suricata:** all 7 rules fired only on attacker traffic, and on none of the ~30,000 legitimate packets (Active Directory, Windows Update, telemetry, an 11.5 MB python.org download).

| Rule | Detects | Alerts |
|---|---|---:|
| 1000001 | NetSupport check-in: POST `/fakeurl.htm`, NetSupport User-Agent | 125 |
| 1000002 / 1000004 | DNS lookup of the C2 / delivery domain | 1 / 1 |
| 1000003 | NetSupport Gateway server header | 2 |
| 1000010 | **Any plain HTTP on port 443** | 3 (rate-limited) |
| 1000011 | **PowerShell User-Agent to the internet** | 1 |
| 1000012 | **NetSupport command format in the body** | 125 |

**portproof:** flags exactly three servers out of 231 TCP flows, and raises no false positives:

```
| Score | Server          | Signals                                                                  |
|   145 | 93.152.209[.]36 | HTTP-on-443 · 60.1 s metronome (CV 0.001) · NetSupport UA · bare-LF HTTP · bare-IP Host |
|    55 | 96.62.224[.]200 | PowerShell UA · bare "Mozilla/5.0" UA · bare-IP Host                     |
|    10 | 167.82.48[.]223 | www.python.org: 11.1 MB by a NON-browser TLS client, 2.1 s after PowerShell |
```

The third line is the JA4 extension's first catch. The python.org download had looked like background noise in every earlier pass. Its TLS fingerprint is the Windows system TLS stack, not the Edge browser, and it sits between the two delivery downloads. That fits a ClickFix pattern Microsoft has documented, in which the chain installs Python straight from python.org. The capture can't prove which process made it, so the report calls it *possibly part of the chain*. **JA4 matches Wireshark's own `tls.handshake.ja4` on all 122 TCP ClientHellos.**

Its first run on the real capture also failed in two ways that the synthetic fixture had hidden. Windows TCP keep-alives were counted as beacons, and NetSupport's bare-LF HTTP framing went unparsed. Both are fixed, and both are now decoys in the fixture so they can't come back.

## Quick start

```bash
sudo apt-get install tshark suricata && sudo python3 -m pip install --break-system-packages scapy

# build the synthetic fixtures and run every check (what CI runs)
python3 -I tests/make_fixture.py tests/synthetic.pcap
python3 -I tests/make_zeek_fixture.py tests/synthetic.pcap tests/zeek_fixture
python3 -I tests/check_suricata.py && python3 -I tests/test_portproof.py && python3 -I tests/beacon_sim.py

# triage any capture, or a folder of Zeek logs (e.g. Security Onion)
python3 -I tool/portproof.py capture.pcap --md triage.md --allow allow.txt
python3 -I tool/portproof.py /nsm/zeek/logs/2026-11-10/ --json triage.json

# re-check the report against the real exercise capture (download it from the exercise page)
./verify_real_pcap.sh 2026-11-10-traffic-analysis-exercise.pcap
REAL_PCAP=2026-11-10-traffic-analysis-exercise.pcap python3 -I tests/test_portproof.py
```

## Beacon scoring, measured

`tests/beacon_sim.py` runs 1,000 simulated two-hour hosts per row:

| Timing | Flagged |
|---|---:|
| 60 s beacon, ±0 to ±30 % jitter | 100 % |
| 60 s beacon, ±35 % jitter | ~95 % |
| 60 s beacon, ±40 % / ±50 % jitter | ~20 % / ~0 % |
| 60 s ±30 % with 10 % of check-ins missed | ~99.8 % |
| Poisson, bursty telemetry, lognormal browsing, gamma(k=4) | 0 % |

These are timing models, not production traffic. False-positive rates on a real network still need measuring.

## Limits

`portproof` can't see inside TLS. A RAT using real TLS with heavy jitter (over ±40 %) evades the mismatch and beacon checks. JA4 helps only when the implant brings its own TLS stack; one that borrows the system's or browser's looks like them. Host telemetry is the next layer. Zeek mode can't time a beacon that rides one long-lived TLS connection, because `conn.log` has a single row for it; PCAP mode can.

## Safety

No live malware is included or needed. The capture isn't committed; download it from the [exercise page](https://malware-traffic-analysis.net/2026/11/10/index.html) (password scheme `infected_YYYYMMDD`). Indicators in prose are defanged; rules contain the literal strings they must match.

## License

[MIT](LICENSE) © 2026 Rangaraju Sai Vivek. JA4 is implemented from FoxIO's published specification; the JA4 TLS client method is BSD 3-Clause ([FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4)).
