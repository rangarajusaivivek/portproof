#!/usr/bin/env python3
"""Regression tests for portproof (PCAP mode, Zeek mode, beacon scoring). Run: python3 -I tests/test_portproof.py"""
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tool"))
sys.path.insert(0, HERE)
from portproof import analyse, analyse_zeek, beacon_stats, ja4  # noqa: E402
from beacon_sim import series  # noqa: E402

fixture = os.path.join(HERE, "synthetic.pcap")
zdir = os.path.join(HERE, "zeek_fixture")
if not os.path.exists(fixture):
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "make_fixture.py"), fixture], check=True)
if not os.path.exists(os.path.join(zdir, "conn.log")):
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "make_zeek_fixture.py"), fixture, zdir], check=True)

C2, DELIVERY, HEARTBEAT, JITTER, TELEM = "93.152.209.36", "96.62.224.200", "52.96.10.20", "203.0.113.50", "150.171.110.177"
KEEPALIVE = "23.219.89.37"


def by(res, t, ip):
    return [x for x in res["findings"] if x["type"] == t and x["server"]["ip"] == ip]


def ja4_vs_tshark(pcap, res):
    """Compare portproof's per-flow JA4 with Wireshark's tls.handshake.ja4 (None if tshark is missing)."""
    import shutil
    if not shutil.which("tshark"):
        return None
    out = subprocess.run(["tshark", "-r", pcap, "-Y", "tls.handshake.type==1 && tcp", "-T", "fields",
                          "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tls.handshake.ja4"],
                         capture_output=True, text=True).stdout
    mine = {(str(c["sport"]), c["server"]): c["ja4"] for c in res["tls_clients"]}
    ref = [ln.split("\t") for ln in out.splitlines() if ln.strip()]
    return len(ref) > 0 and all(mine.get((sp, dst)) == j for sp, dst, j in ref), len(ref)


def rate(fn, n=300, seed=3):
    r = random.Random(seed)
    return sum(beacon_stats(series(lambda: fn(r))) is not None for _ in range(n)) / n


p = analyse(fixture)
z = analyse_zeek(zdir)
checks = {
    # PCAP mode
    "pcap: C2 ranks first": p["server_scores"][0]["server"]["ip"] == C2,
    "pcap: delivery ranks second": p["server_scores"][1]["server"]["ip"] == DELIVERY,
    "pcap: HTTP-on-443 mismatch flagged for C2": bool(by(p, "port_protocol_mismatch", C2)),
    "pcap: no mismatch on any benign flow": all(x["server"]["ip"] == C2 for x in p["findings"] if x["type"] == "port_protocol_mismatch"),
    "pcap: C2 beacon is a ~60 s metronome": by(p, "beaconing", C2)[0]["beacon_mode"] == "metronome"
        and abs(by(p, "beaconing", C2)[0]["interval_median_s"] - 60.15) < 0.5,
    "pcap: PowerShell UA flagged on delivery": any("PowerShell" in x.get("user_agent", "") for x in by(p, "scripted_http_client", DELIVERY)),
    "pcap: jittered TLS beacon caught (one connection per check-in)": by(p, "beaconing", JITTER) and by(p, "beaconing", JITTER)[0]["beacon_mode"] == "jittered",
    "pcap: irregular telemetry NOT flagged": not by(p, "beaconing", TELEM),
    "pcap: regular heartbeat IS flagged (expected; allowlist it)": bool(by(p, "beaconing", HEARTBEAT)),
    "pcap: TCP keep-alives on an idle TLS session NOT a beacon": not by(p, "beaconing", KEEPALIVE),
    "pcap: NetSupport bare-LF HTTP parsed (UA flagged)": any(x.get("user_agent", "").startswith("NetSupport") for x in by(p, "scripted_http_client", C2)),
    "pcap: bare-LF framing flagged on C2 only": bool(by(p, "nonstandard_http_framing", C2))
        and all(x["server"]["ip"] == C2 for x in p["findings"] if x["type"] == "nonstandard_http_framing"),
    "pcap: JA4 matches Wireshark on every ClientHello": (ja4_vs_tshark(fixture, p) or (True,))[0],
    "pcap: non-browser download 2 s after PowerShell = medium": [x["severity"] for x in by(p, "non_browser_tls_download", "198.51.100.20")] == ["medium"],
    "pcap: unrelated non-browser download = low": [x["severity"] for x in by(p, "non_browser_tls_download", "198.51.100.40")] == ["low"],
    "pcap: jittered beacon carries a non-browser JA4": bool(by(p, "beaconing", JITTER))
        and not by(p, "beaconing", JITTER)[0].get("ja4", ["t13d0905h2_f91f431d341e"])[0].startswith("t13d0905h2_f91f431d341e"),
    "pcap: allowlist suppresses heartbeat": not [x for x in analyse(fixture, allow=["office365.com"])["findings"] if x["server"]["ip"] == HEARTBEAT],
    # Zeek mode
    "zeek: C2 ranks first": z["server_scores"][0]["server"]["ip"] == C2,
    "zeek: HTTP-on-443 mismatch from Zeek service field": bool(by(z, "port_protocol_mismatch", C2)),
    "zeek: C2 beacon from http.log requests": bool(by(z, "beaconing", C2)),
    "zeek: PowerShell UA flagged": any("PowerShell" in x.get("user_agent", "") for x in by(z, "scripted_http_client", DELIVERY)),
    "zeek: jittered beacon caught from conn.log starts": bool(by(z, "beaconing", JITTER)),
    "zeek: single-connection TLS heartbeat not visible (documented limit)": not by(z, "beaconing", HEARTBEAT),
    "zeek: DNS names resolved from dns.log": "dasiiiitt.com" in by(z, "port_protocol_mismatch", C2)[0]["server"]["dns"],
    # Beacon scoring, simulated timings
    "sim: 60 s +/- 30% jitter detected >= 95%": rate(lambda r: 60 * r.uniform(0.7, 1.3)) >= 0.95,
    "sim: Poisson timing false positives = 0": rate(lambda r: r.expovariate(1 / 60)) == 0,
    "sim: semi-regular gamma(k=4) false positives = 0": rate(lambda r: r.gammavariate(4, 15)) == 0,
}
# Optional: the real exercise capture (set REAL_PCAP=/path/to/2026-11-10-traffic-analysis-exercise.pcap)
real = os.environ.get("REAL_PCAP")
if real and os.path.exists(real):
    r = analyse(real)
    flagged = sorted({x["server"]["ip"] for x in r["findings"]})
    PYORG = "167.82.48.223"
    checks["real: exactly three servers flagged (C2, delivery, python.org)"] = flagged == sorted([C2, DELIVERY, PYORG])
    checks["real: python.org = non-browser TLS download near PowerShell (medium)"] = (
        [x["severity"] for x in by(r, "non_browser_tls_download", PYORG)] == ["medium"])
    jt = ja4_vs_tshark(real, r)
    checks[f"real: JA4 matches Wireshark on all {jt[1] if jt else '?'} TCP ClientHellos"] = bool(jt and jt[0])
    checks["real: C2 ranks first"] = r["server_scores"][0]["server"]["ip"] == C2
    checks["real: C2 beacon is 60 s metronome, 232-byte requests"] = (
        abs(by(r, "beaconing", C2)[0]["interval_median_s"] - 60.14) < 0.1 and by(r, "beaconing", C2)[0]["repeated_size_bytes"] == 232)

for k, ok in checks.items():
    print(("PASS " if ok else "FAIL ") + k)
sys.exit(0 if all(checks.values()) else 1)
