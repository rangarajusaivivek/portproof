# Lucky Turkey — NetSupport RAT PCAP analysis and IOC-free detections

Analysis of the malware-traffic-analysis.net 2026-11-10 exercise ("The Lucky Turkey"): a Windows host infected with
NetSupport RAT whose C2 ran **plaintext HTTP on port 443**, beaconing every 60 s after a PowerShell-based delivery.
The repository turns that analysis into detections that are **executed in CI**, not just written down.

| Path | What it is |
|---|---|
| `report/report_v2.md` | The full analysis; `report/build.py` renders the PDF |
| `detection/lucky_turkey.rules` | 7 Suricata 7 rules: 4 campaign-specific, 3 behavioural (HTTP-on-443, PowerShell UA, NetSupport command body) |
| `tool/portproof.py` | IOC-free triage of a PCAP **or a directory of Zeek logs**: port/protocol mismatch, metronome *and* jittered beaconing, scripted User-Agents |
| `tests/make_fixture.py` | Builds a **synthetic** PCAP with the same traffic shape plus decoys (test fixture, not evidence) |
| `tests/make_zeek_fixture.py` | Derives Zeek-schema logs from the fixture with tshark (not produced by Zeek itself) |
| `tests/check_suricata.py` | Asserts exact alert counts per rule and server; fails if a rule stops loading or fires on a decoy |
| `tests/test_portproof.py` | 23 regression checks across PCAP mode, Zeek mode and beacon scoring, plus 3 on the real capture when `REAL_PCAP` is set |
| `tests/beacon_sim.py` | Monte Carlo detection / false-positive table for the beacon scoring |
| `verify_real_pcap.sh` | Re-measures every number the report marks OPEN on the real capture |

## Quick start

    sudo apt-get install tshark suricata && pip install scapy
    python3 -I tests/make_fixture.py tests/synthetic.pcap
    python3 -I tests/make_zeek_fixture.py tests/synthetic.pcap tests/zeek_fixture
    python3 -I tests/check_suricata.py && python3 -I tests/test_portproof.py

    # triage any capture, or a folder of Zeek logs (e.g. from Security Onion)
    python3 -I tool/portproof.py capture.pcap --md triage.md --allow allow.txt
    python3 -I tool/portproof.py /nsm/zeek/logs/2026-11-10/ --json triage.json

## Beacon scoring, measured (tests/beacon_sim.py, 1,000 simulated two-hour hosts per row)

| Timing | Flagged |
|---|---:|
| 60 s beacon, +/-0 to 30 % jitter | 100 % |
| 60 s beacon, +/-35 % | ~95 % |
| 60 s beacon, +/-40 % / +/-50 % | ~20 % / ~0 % |
| 60 s +/-30 % with 10 % missed check-ins | ~99.8 % |
| Poisson, bursty telemetry, lognormal browsing, gamma(k=4) | 0 % |

These are timing models, not production traffic: real-network false-positive rates still need measuring.

## On the real capture (v2.2)

SHA-256 matches the published sample. All 7 Suricata rules fire exactly as on the fixture (125 / 1 / 2 / 1 / 3 / 1 / 125) and on nothing else. `portproof` flags exactly two of 231 flows' servers, the C2 and the delivery host, after two fixes the real traffic forced: TCP keep-alive probes are no longer counted as beacon messages, and NetSupport's bare-LF HTTP framing is parsed (and now flagged).

## Safety

No live malware is included or needed. The real capture is not in this repo (download it from the exercise page;
password scheme `infected_YYYYMMDD`). Indicators in prose are defanged; rules contain the literal strings they match.
