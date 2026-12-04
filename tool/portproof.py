#!/usr/bin/env python3
"""portproof - IOC-free triage of a PCAP for the three signals that exposed the Lucky Turkey RAT.

  1. Port/protocol mismatch  - what is actually on the wire vs. what the port implies
                               (e.g. plaintext HTTP on 443, TLS on 80, SSH on 443).
  2. Beaconing               - client->server messages at a fixed interval with low jitter
                               and repeated message sizes, across one or many connections.
  3. Scripted delivery       - outbound HTTP whose User-Agent is a script/tool, not a browser
                               (PowerShell, curl, python, certutil, ...), or that uses a bare IP as Host.

No threat-intel feed and no signatures for a specific family: the point is to catch the
*next* RAT that changes its domain, IP and User-Agent but keeps the behaviour.

Usage:
    python3 -I portproof.py capture.pcap | zeek_log_dir/ [--json out.json] [--md out.md] [--allow allow.txt]
            [--min-events 10] [--max-cv 0.15] [--beat-tol 0.3]

allow.txt: one IP, CIDR-less, or SNI/Host suffix per line (e.g. 52.96.10.20, office365.com) to
suppress known-good beaconers after review. Read-only: never contacts any host.
"""
import argparse
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

try:
    from scapy.all import DNS, DNSRR, IP, TCP, UDP, PcapReader, Raw  # noqa: F401
except ImportError:  # pragma: no cover
    sys.exit("portproof needs scapy:  pip install scapy")

EXPECTED = {80: "HTTP", 8080: "HTTP", 443: "TLS", 8443: "TLS", 993: "TLS", 995: "TLS", 465: "TLS",
            22: "SSH", 25: "SMTP", 587: "SMTP", 21: "FTP"}
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ")
SCRIPTED_UA = [
    (re.compile(r"WindowsPowerShell|PowerShell", re.I), "PowerShell", "T1059.001"),
    (re.compile(r"^curl/", re.I), "curl", "T1105"),
    (re.compile(r"^Wget", re.I), "wget", "T1105"),
    (re.compile(r"python-requests|Python-urllib|aiohttp", re.I), "Python HTTP library", "T1059.006"),
    (re.compile(r"CertUtil", re.I), "certutil", "T1105"),
    (re.compile(r"^Go-http-client", re.I), "Go HTTP client", "T1105"),
    (re.compile(r"NetSupport", re.I), "NetSupport client", "T1219"),
    (re.compile(r"^Mozilla/5\.0$"), "bare 'Mozilla/5.0' (no browser tokens)", "T1105"),
]
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$")
MSG_GAP = 1.0  # client payloads closer than this belong to the same message
BULK_BYTES = 1_000_000  # non_browser_tls_download: minimum bytes received
BULK_WINDOW = 120.0     # ... and how close to a scripted HTTP request it counts as correlated


def classify(payload: bytes) -> str:
    if len(payload) >= 3 and payload[0] == 0x16 and payload[1] == 0x03:
        return "TLS"
    if payload.startswith(HTTP_METHODS):
        return "HTTP"
    if payload.startswith(b"SSH-"):
        return "SSH"
    if payload[:4] in (b"EHLO", b"HELO"):
        return "SMTP"
    return "OTHER"


def sni_from_hello(p: bytes):
    """Pull the SNI from a TLS ClientHello; None if absent or truncated."""
    try:
        if p[5] != 1:
            return None
        i = 9 + 2 + 32
        i += 1 + p[i]
        i += 2 + int.from_bytes(p[i:i + 2], "big")
        i += 1 + p[i]
        end = i + 2 + int.from_bytes(p[i:i + 2], "big")
        i += 2
        while i + 4 <= end:
            etype, elen = int.from_bytes(p[i:i + 2], "big"), int.from_bytes(p[i + 2:i + 4], "big")
            if etype == 0:
                n = int.from_bytes(p[i + 7:i + 9], "big")
                return p[i + 9:i + 9 + n].decode("ascii", "replace")
            i += 4 + elen
    except (IndexError, ValueError):
        return None
    return None


GREASE = {0x0A0A + 0x1010 * i for i in range(16)}


def ja4(p: bytes):
    """JA4 TLS client fingerprint (FoxIO spec) from a TCP payload holding a ClientHello record.

    a = t + version + d/i (SNI) + cipher count + extension count + ALPN first/last char
    b = sha256(sorted ciphers)[:12]
    c = sha256(sorted extensions without SNI/ALPN + '_' + signature algorithms in order)[:12]
    GREASE values are ignored everywhere. Returns None if the payload is not a parsable ClientHello.
    Cross-checked against Wireshark 4.2's tls.handshake.ja4 on the Lucky Turkey capture (tests).
    """
    import hashlib
    try:
        if p[0] != 0x16 or p[5] != 0x01:
            return None
        i = 9
        legacy = int.from_bytes(p[i:i + 2], "big")
        i += 2 + 32
        i += 1 + p[i]
        n = int.from_bytes(p[i:i + 2], "big")
        ciphers = [int.from_bytes(p[i + 2 + k:i + 4 + k], "big") for k in range(0, n, 2)]
        i += 2 + n
        i += 1 + p[i]
        end = i + 2 + int.from_bytes(p[i:i + 2], "big")
        i += 2
        exts, sigalgs, versions, alpn, sni = [], [], [], None, False
        while i + 4 <= end:
            et, el = int.from_bytes(p[i:i + 2], "big"), int.from_bytes(p[i + 2:i + 4], "big")
            body = p[i + 4:i + 4 + el]
            if et not in GREASE:
                exts.append(et)
            if et == 0x0000:
                sni = True
            elif et == 0x0010 and len(body) > 3:
                ln = body[2]
                alpn = body[3:3 + ln]
            elif et == 0x000D and len(body) >= 2:
                sl = int.from_bytes(body[0:2], "big")
                sigalgs = [int.from_bytes(body[2 + k:4 + k], "big") for k in range(0, sl, 2)]
            elif et == 0x002B and len(body) >= 1:
                versions = [int.from_bytes(body[1 + k:3 + k], "big") for k in range(0, body[0], 2)]
            i += 4 + el
    except (IndexError, ValueError):
        return None
    ciphers = [c for c in ciphers if c not in GREASE]
    versions = [v for v in versions if v not in GREASE]
    ver = max(versions) if versions else legacy
    vmap = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}
    vtxt = vmap.get(ver, "00")
    if alpn:
        a0, a1 = chr(alpn[0]), chr(alpn[-1])
        al = a0 + a1 if (a0.isascii() and a0.isalnum() and a1.isascii() and a1.isalnum()) \
            else f"{alpn[0]:02x}"[0] + f"{alpn[-1]:02x}"[-1]
    else:
        al = "00"
    part_a = f"t{vtxt}{'d' if sni else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{al}"

    def h(s):
        return hashlib.sha256(s.encode()).hexdigest()[:12] if s else "000000000000"

    part_b = h(",".join(f"{c:04x}" for c in sorted(ciphers)))
    ext_s = ",".join(f"{e:04x}" for e in sorted(x for x in exts if x not in (0x0000, 0x0010)))
    sig_s = ",".join(f"{s:04x}" for s in sigalgs)
    part_c = h(ext_s + ("_" + sig_s if sig_s else "")) if ext_s else "000000000000"
    return f"{part_a}_{part_b}_{part_c}"


def parse_http_request(p: bytes):
    """Parse a request with CRLF framing (RFC 9112) or bare-LF framing. Bare LF is recorded: browsers and
    mainstream HTTP libraries never send it, but NetSupport's client does (seen in the Lucky Turkey capture)."""
    crlf = b"\r\n\r\n" in p[:4096] or (b"\r\n" in p[:200])
    term, eol = (b"\r\n\r\n", b"\r\n") if crlf else (b"\n\n", b"\n")
    head, _, body = p.partition(term)
    lines = head.split(eol)
    try:
        method, uri, _ = lines[0].decode("latin-1").split(" ", 2)
    except ValueError:
        return None
    hdr = {}
    for ln in lines[1:]:
        k, _, v = ln.decode("latin-1").partition(":")
        hdr[k.strip().lower()] = v.strip()
    return {"method": method, "uri": uri, "host": hdr.get("host", ""), "ua": hdr.get("user-agent", ""),
            "content_length": int(hdr["content-length"]) if hdr.get("content-length", "").isdigit() else None,
            "header_bytes": len(head) + len(term), "bare_lf": not crlf}


def ts(t):
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"


def beacon_stats(times, min_events=10, max_cv=0.15, beat_tol=0.3, min_beat_share=0.8):
    """Two tests on the gaps between client messages (start-up bursts < 2 s dropped):

    metronome - coefficient of variation of the gaps <= max_cv (fixed-interval beacons).
    on-beat   - share of gaps within +/- beat_tol of 1x, 2x or 3x the median gap >= min_beat_share.
                Tolerates configured jitter (default up to +/- 30 %, see tests/beacon_sim.py) and missed check-ins, which
                defeat a plain CV test. Returns None if neither test passes.
    """
    gaps = [y - x for x, y in zip(times, times[1:])]
    steady = [g for g in gaps if g >= 2.0]
    if len(steady) < min_events:
        return None
    mean = statistics.fmean(steady)
    med = statistics.median(steady)
    sd = statistics.pstdev(steady)
    cv = sd / mean if mean else 1.0
    on_beat = 0
    for g in steady:
        k = max(1, round(g / med))
        if k <= 3 and abs(g - k * med) <= beat_tol * med:
            on_beat += 1
    share = on_beat / len(steady)
    metronome = cv <= max_cv
    if not metronome and share < min_beat_share:
        return None
    return {"n": len(steady), "mean": mean, "median": med, "sd": sd, "cv": cv, "min": min(steady),
            "max": max(steady), "beat_share": share, "tol": beat_tol, "mode": "metronome" if metronome else "jittered"}


def beacon_finding(cli, server, dport, proto, conns, nmsgs, b, times, top_size, top_n, up, down):
    if b["mode"] == "metronome":
        sev = "high" if b["cv"] < 0.05 and b["n"] >= 20 else "medium"
        why = (f"{nmsgs} client messages, every {b['mean']:.1f}s +/- {b['sd']:.2f}s (CV {b['cv']:.3f}). "
               "Humans do not browse like this.")
    else:
        sev = "medium"
        why = (f"{nmsgs} client messages around a {b['median']:.1f}s period with jitter (CV {b['cv']:.2f}), "
               f"but {b['beat_share']:.0%} of gaps land within {b['tol']:.0%} of 1-3x that period: "
               "a jittered beacon, with some check-ins skipped.")
    if top_size is not None:
        why += f" {top_n}/{nmsgs} messages are exactly {top_size} bytes."
    return {
        "type": "beaconing", "severity": sev, "attack": ["T1071"], "client": cli, "server": server, "dport": dport,
        "protocol": proto, "connections": conns, "messages": nmsgs, "beacon_mode": b["mode"],
        "interval_mean_s": round(b["mean"], 2), "interval_median_s": round(b["median"], 2),
        "interval_min_s": round(b["min"], 2), "interval_max_s": round(b["max"], 2),
        "jitter_cv": round(b["cv"], 4), "on_beat_share": round(b["beat_share"], 3),
        "repeated_size_bytes": top_size, "repeated_size_share": round(top_n / nmsgs, 3) if top_size is not None else None,
        "bytes_up": up, "bytes_down": down, "first_seen": ts(times[0]), "last_seen": ts(times[-1]), "why": why}


class Flow:
    __slots__ = ("cli", "srv", "sport", "dport", "first", "last", "proto", "sni", "msgs", "last_cpay", "cnext", "keepalives", "hello", "ja4",
                 "cur_size", "cbytes", "sbytes", "spayloads")

    def __init__(self, cli, srv, sport, dport, t):
        self.cli, self.srv, self.sport, self.dport = cli, srv, sport, dport
        self.first = self.last = t
        self.proto = None
        self.sni = None
        self.msgs = []          # (start_time, size) of client messages
        self.last_cpay = None
        self.cur_size = 0
        self.cbytes = self.sbytes = 0
        self.spayloads = 0
        self.cnext = None       # next expected client sequence number
        self.keepalives = 0
        self.hello = None      # ClientHello bytes being reassembled (bytearray) until complete
        self.ja4 = None


def analyse(path, min_events=10, max_cv=0.15, allow=(), beat_tol=0.3, min_beat_share=0.8):
    flows = {}
    dns_names = defaultdict(set)      # ip -> names
    dns_first = {}                    # (ip) -> first answer time
    http = []
    npk = 0
    t_first = t_last = None

    with PcapReader(path) as rd:
        for pkt in rd:
            npk += 1
            t = float(pkt.time)
            t_first = t if t_first is None else t_first
            t_last = t
            if IP not in pkt:
                continue
            ip = pkt[IP]
            if UDP in pkt and DNS in pkt and pkt[DNS].qr == 1 and pkt[DNS].an:
                rr = pkt[DNS].an
                for k in range(pkt[DNS].ancount or 0):
                    try:
                        r = rr[k]
                    except IndexError:
                        break
                    if getattr(r, "type", None) == 1:
                        name = r.rrname.decode(errors="replace").rstrip(".")
                        dns_names[str(r.rdata)].add(name)
                        dns_first.setdefault(str(r.rdata), t)
                continue
            if TCP not in pkt:
                continue
            tcp = pkt[TCP]
            a, b = (ip.src, tcp.sport), (ip.dst, tcp.dport)
            key = (a, b) if (a, b) in flows else (b, a) if (b, a) in flows else None
            if key is None:
                syn_only = tcp.flags & 0x02 and not tcp.flags & 0x10
                if syn_only or tcp.dport < tcp.sport:
                    key = (a, b)
                else:
                    key = (b, a)
                flows[key] = Flow(key[0][0], key[1][0], key[0][1], key[1][1], t)
            f = flows[key]
            f.last = t
            pay = bytes(tcp.payload) if tcp.payload else b""
            if not pay:
                continue
            from_client = (ip.src, tcp.sport) == key[0]
            if from_client:
                # TCP keep-alive probe: 0-1 byte segment re-sending the last acknowledged byte (seq = next-1).
                # Windows sends these every 45 s on idle connections; counting them as messages makes every
                # idle TLS session look like a beacon (found on the real Lucky Turkey capture).
                if len(pay) <= 1 and f.cnext is not None and (tcp.seq + 1) % 2**32 == f.cnext:
                    f.keepalives += 1
                    continue
                end = (tcp.seq + len(pay)) % 2**32
                if f.cnext is None or ((end - f.cnext) % 2**32) < 2**31:
                    f.cnext = end
                f.cbytes += len(pay)
                if f.proto is None:
                    f.proto = classify(pay)
                    if f.proto == "TLS":
                        f.hello = bytearray()
                # Reassemble the ClientHello: post-quantum key shares make Chrome/Edge hellos span
                # two TCP segments, and fingerprinting only the first segment fails silently.
                if f.hello is not None:
                    f.hello += pay
                    need = 5 + int.from_bytes(f.hello[3:5], "big") if len(f.hello) >= 5 else None
                    if need is not None and len(f.hello) >= need:
                        hb = bytes(f.hello[:need])
                        f.sni, f.ja4 = sni_from_hello(hb), ja4(hb)
                        f.hello = None
                    elif len(f.hello) > 65536:
                        f.hello = None
                if f.last_cpay is None or t - f.last_cpay > MSG_GAP:
                    f.msgs.append([t, len(pay)])
                else:
                    f.msgs[-1][1] += len(pay)
                f.last_cpay = t
                if pay.startswith(HTTP_METHODS):
                    r = parse_http_request(pay)
                    if r:
                        r.update(time=t, cli=f.cli, srv=f.srv, dport=f.dport,
                                 body_bytes=len(pay) - r["header_bytes"], frame_payload=len(pay))
                        http.append(r)
            else:
                f.sbytes += len(pay)
                f.spayloads += 1
    capture = {"source": "pcap", "file": path, "packets": npk, "start": ts(t_first) if t_first else None,
               "end": ts(t_last) if t_last else None, "tcp_flows": len(flows), "http_requests": len(http)}
    return detect(list(flows.values()), http, dns_names, capture, allow, min_events, max_cv, beat_tol, min_beat_share)


def detect(flows, http, dns_names, capture, allow=(), min_events=10, max_cv=0.15, beat_tol=0.3, min_beat_share=0.8):
    """Shared detection core: flows are Flow objects, http is a list of request dicts, dns_names maps ip -> names."""

    def label(ip, sni=None, host=None):
        names = sorted(dns_names.get(ip, ()))
        return {"ip": ip, "dns": names, "sni": sni, "host": host}

    def allowed(ip, *names):
        for a in allow:
            if a == ip or any(n and (n == a or n.endswith("." + a) or n.endswith(a)) for n in names):
                return True
        return False

    findings = []

    # 1. Port/protocol mismatch
    for f in flows:
        exp = EXPECTED.get(f.dport)
        if exp and f.proto and f.proto not in (exp, "OTHER") and f.proto != exp:
            findings.append({
                "type": "port_protocol_mismatch", "severity": "high", "attack": ["T1571"],
                "client": f.cli, "server": label(f.srv, f.sni), "dport": f.dport,
                "observed": f.proto, "expected": exp, "first_seen": ts(f.first), "last_seen": ts(f.last),
                "why": f"Port {f.dport} implies {exp}, but the traffic on it is {f.proto}. "
                       f"Rules keyed on the port ('443 = TLS') will not inspect this correctly."})

    # 2. Beaconing, aggregated per client -> server:port across connections
    groups = defaultdict(list)
    meta = {}
    for f in flows:
        groups[(f.cli, f.srv, f.dport)].extend(f.msgs)
        m = meta.setdefault((f.cli, f.srv, f.dport), {"conns": 0, "sni": f.sni, "proto": f.proto,
                                                     "up": 0, "down": 0, "ja4": set()})
        if getattr(f, "ja4", None):
            m["ja4"].add(f.ja4)
        m["conns"] += 1
        m["up"] += f.cbytes
        m["down"] += f.sbytes
    for (cli, srv, dport), msgs in groups.items():
        if len(msgs) < min_events + 1:
            continue
        msgs.sort()
        times = [m[0] for m in msgs]
        b = beacon_stats(times, min_events, max_cv, beat_tol, min_beat_share)
        if not b:
            continue
        sizes = Counter(m[1] for m in msgs)
        top_size, top_n = sizes.most_common(1)[0]
        host = next((h["host"] for h in http if h["srv"] == srv and h["dport"] == dport), None)
        m = meta[(cli, srv, dport)]
        if allowed(srv, m["sni"], host, *dns_names.get(srv, ())):
            continue
        bf = beacon_finding(cli, label(srv, m["sni"], host), dport, m["proto"], m["conns"], len(msgs),
                            b, times, top_size, top_n, m["up"], m["down"])
        if m["ja4"]:
            bf["ja4"] = sorted(m["ja4"])
        findings.append(bf)

    # 3. Scripted / non-browser HTTP clients and bare-IP hosts
    seen = set()
    for r in http:
        for rx, what, tech in SCRIPTED_UA:
            if r["ua"] and rx.search(r["ua"]):
                k = ("ua", r["cli"], r["srv"], what)
                if k in seen:
                    break
                seen.add(k)
                findings.append({
                    "type": "scripted_http_client", "severity": "high" if what in ("PowerShell", "NetSupport client") else "medium",
                    "attack": [tech], "client": r["cli"], "server": label(r["srv"], host=r["host"]), "dport": r["dport"],
                    "request": f'{r["method"]} {r["uri"]}', "user_agent": r["ua"], "first_seen": ts(r["time"]),
                    "why": f"User-Agent identifies {what}; a browser never sends this."})
                break
        if r.get("bare_lf") and ("lf", r["cli"], r["srv"]) not in seen:
            seen.add(("lf", r["cli"], r["srv"]))
            findings.append({
                "type": "nonstandard_http_framing", "severity": "medium", "attack": ["T1071.001"], "client": r["cli"],
                "server": label(r["srv"], host=r["host"]), "dport": r["dport"], "request": f'{r["method"]} {r["uri"]}',
                "user_agent": r["ua"], "first_seen": ts(r["time"]),
                "why": "HTTP request uses bare LF line endings instead of CRLF. Browsers and standard HTTP "
                       "libraries never do this; custom or legacy malware clients often do."})
        if IPV4.match(r["host"] or "") and ("ip", r["cli"], r["srv"]) not in seen:
            seen.add(("ip", r["cli"], r["srv"]))
            findings.append({
                "type": "bare_ip_http_host", "severity": "low", "attack": ["T1105"], "client": r["cli"],
                "server": label(r["srv"], host=r["host"]), "dport": r["dport"], "request": f'{r["method"]} {r["uri"]}',
                "user_agent": r["ua"], "first_seen": ts(r["time"]),
                "why": "HTTP Host header is a bare IP address (no domain name)."})

    # 4. Bulk TLS download by a client that is not the host's browser (JA4).
    #    The browser family = the JA4 "a_b" prefix (version, SNI, counts, ALPN + cipher set) seen with
    #    ALPN h2 towards the most distinct servers from that client; it is stable per browser build,
    #    while JA4 part c varies with each connection's extension set. A large download through another
    #    TLS stack (Windows schannel/WinHTTP/.NET, Python, Go, ...) is context on its own and becomes
    #    medium severity within BULK_WINDOW s of a scripted HTTP request from the same client.
    by_cli = defaultdict(lambda: defaultdict(set))
    for f in flows:
        j = getattr(f, "ja4", None)
        if j and j.split("_")[0].endswith("h2"):
            by_cli[f.cli]["_".join(j.split("_")[:2])].add(f.sni or f.srv)
    browser = {c: max(fam.items(), key=lambda kv: len(kv[1]))[0] for c, fam in by_cli.items()
               if fam and max(len(v) for v in fam.values()) >= 3}
    scripted_t = defaultdict(list)
    for r in http:
        if r["ua"] and any(rx.search(r["ua"]) for rx, what, _ in SCRIPTED_UA if what != "NetSupport client"):
            scripted_t[r["cli"]].append((r["time"], r["ua"]))
    for f in flows:
        j = getattr(f, "ja4", None)
        if not j or f.cli not in browser or f.sbytes < BULK_BYTES:
            continue
        fam = "_".join(j.split("_")[:2])
        if fam == browser[f.cli] or allowed(f.srv, f.sni, *dns_names.get(f.srv, ())):
            continue
        near = [(t, ua) for t, ua in scripted_t.get(f.cli, []) if abs(t - f.first) <= BULK_WINDOW]
        why = (f"{f.sbytes / 1e6:.1f} MB downloaded over TLS by a client whose fingerprint ({j}) is not this "
               f"host's browser ({browser[f.cli]}_*), e.g. the Windows TLS stack, a script or an updater.")
        if near:
            dt = f.first - near[0][0]
            why += (f" It starts {abs(dt):.1f} s {'after' if dt >= 0 else 'before'} a scripted HTTP request "
                    f"(User-Agent: {near[0][1][:60]}) from the same client.")
        findings.append({
            "type": "non_browser_tls_download", "severity": "medium" if near else "low",
            "attack": ["T1105"], "client": f.cli, "server": label(f.srv, f.sni), "dport": f.dport,
            "ja4": j, "browser_ja4_prefix": browser[f.cli], "bytes_down": f.sbytes,
            "near_scripted_request": bool(near), "first_seen": ts(f.first), "why": why})

    # Score per server so correlated weak signals outrank a single strong one.
    weight = {"port_protocol_mismatch": 40, "beaconing": 35, "scripted_http_client": 20,
              "nonstandard_http_framing": 15, "non_browser_tls_download": 10, "bare_ip_http_host": 5}
    score = Counter()
    for fd in findings:
        score[fd["server"]["ip"]] += weight[fd["type"]] + (10 if fd["severity"] == "high" else 0)
    for fd in findings:
        fd["server_score"] = score[fd["server"]["ip"]]
    findings.sort(key=lambda d: (-d["server_score"], d["server"]["ip"], -weight[d["type"]]))

    http_summary = [{k: r.get(k) for k in ("method", "uri", "host", "ua", "content_length", "header_bytes",
                                           "body_bytes", "frame_payload", "dport")} | {"time": ts(r["time"]),
                                                                                       "server": r["srv"]} for r in http]
    tls_clients = [{"client": f.cli, "sport": f.sport, "server": f.srv, "dport": f.dport, "sni": f.sni, "ja4": f.ja4,
                    "first_seen": ts(f.first)} for f in flows if getattr(f, "ja4", None)]
    return {
        "capture": capture,
        "tls_clients": tls_clients,
        "server_scores": [{"server": next((f["server"] for f in findings if f["server"]["ip"] == ip), label(ip)),
                           "score": s} for ip, s in score.most_common()],
        "findings": findings,
        "http_requests": http_summary,
    }


ZEEK_SERVICE = {"http": "HTTP", "ssl": "TLS", "ssh": "SSH", "smtp": "SMTP", "ftp": "FTP"}


def read_zeek_log(path):
    """Yield dicts from a Zeek log in either TSV (#fields header) or JSON-lines format; .gz accepted."""
    import gzip
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        fields, sep, setsep = None, "\t", ","
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                yield json.loads(line)
                continue
            if line.startswith("#separator"):
                sep = line.split(" ", 1)[1].encode().decode("unicode_escape")
            elif line.startswith("#set_separator"):
                setsep = line.split(sep, 1)[1]
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            elif line.startswith("#"):
                continue
            elif fields:
                row = {}
                for k, v in zip(fields, line.split(sep)):
                    if v in ("-", "(empty)"):
                        v = None if v == "-" else []
                    elif k in ("answers", "service") and v is not None:
                        v = v.split(setsep)
                    row[k] = v
                yield row


def _zf(row, key, cast=str, default=None):
    v = row.get(key)
    if v is None or v == []:
        return default
    try:
        return cast(v)
    except (TypeError, ValueError):
        return default


def analyse_zeek(zdir, min_events=10, max_cv=0.15, allow=(), beat_tol=0.3, min_beat_share=0.8):
    """Same detections from Zeek conn/http/dns/ssl logs instead of a PCAP.

    Differences from PCAP mode, by design of Zeek's logs:
      * protocol comes from Zeek's content-based `service` field (DPD), not from portproof's own classifier;
      * beacon events are HTTP requests (http.log) or connection starts (conn.log). A beacon that reuses one
        long-lived TLS connection is invisible here - conn.log has one row for it - but visible in PCAP mode.
    """
    import glob
    import os

    def find(name):
        hits = sorted(glob.glob(os.path.join(zdir, f"{name}*.log*")))
        return hits

    dns_names = defaultdict(set)
    for p in find("dns"):
        for r in read_zeek_log(p):
            q = _zf(r, "query")
            ans = r.get("answers") or []
            if isinstance(ans, str):
                ans = ans.split(",")
            for a in ans:
                if q and IPV4.match(a or ""):
                    dns_names[a].add(q)
    sni, ja4s = {}, {}
    for p in find("ssl"):
        for r in read_zeek_log(p):
            if _zf(r, "uid") and _zf(r, "server_name"):
                sni[r["uid"]] = r["server_name"]
            if _zf(r, "uid") and _zf(r, "ja4"):
                ja4s[r["uid"]] = r["ja4"]
    http, http_by_uid = [], defaultdict(list)
    for p in find("http"):
        for r in read_zeek_log(p):
            t = _zf(r, "ts", float)
            if t is None:
                continue
            req = {"method": _zf(r, "method", default=""), "uri": _zf(r, "uri", default=""),
                   "host": _zf(r, "host", default=""), "ua": _zf(r, "user_agent", default=""),
                   "content_length": _zf(r, "request_body_len", int), "time": t,
                   "cli": _zf(r, "id.orig_h"), "srv": _zf(r, "id.resp_h"), "dport": _zf(r, "id.resp_p", int)}
            http.append(req)
            http_by_uid[_zf(r, "uid")].append(req)
    flows = []
    t_first = t_last = None
    for p in find("conn"):
        for r in read_zeek_log(p):
            if _zf(r, "proto") not in (None, "tcp"):
                continue
            t = _zf(r, "ts", float)
            if t is None:
                continue
            dur = _zf(r, "duration", float, 0.0)
            f = Flow(_zf(r, "id.orig_h"), _zf(r, "id.resp_h"), _zf(r, "id.orig_p", int), _zf(r, "id.resp_p", int), t)
            f.last = t + dur
            svc = r.get("service") or []
            if isinstance(svc, str):
                svc = svc.split(",")
            protos = [ZEEK_SERVICE[x] for x in svc if x in ZEEK_SERVICE]
            f.proto = protos[0] if protos else None
            uid = _zf(r, "uid")
            f.sni = sni.get(uid)
            f.ja4 = ja4s.get(uid)
            f.cbytes = _zf(r, "orig_bytes", int, 0)
            f.sbytes = _zf(r, "resp_bytes", int, 0)
            reqs = http_by_uid.get(uid)
            if reqs:
                f.msgs = [[q["time"], q["content_length"] or 0] for q in reqs]
            elif f.cbytes:
                f.msgs = [[t, f.cbytes]]
            flows.append(f)
            t_first = t if t_first is None else min(t_first, t)
            t_last = f.last if t_last is None else max(t_last, f.last)
    capture = {"source": "zeek", "file": zdir, "packets": None, "start": ts(t_first) if t_first else None,
               "end": ts(t_last) if t_last else None, "tcp_flows": len(flows), "http_requests": len(http)}
    return detect(flows, http, dns_names, capture, allow, min_events, max_cv, beat_tol, min_beat_share)


def defang(s):
    return re.sub(r"\.(?=[^.]*$)", "[.]", s) if s else s


def to_markdown(res):
    c = res["capture"]
    size = f"{c['packets']:,} packets, " if c.get("packets") is not None else "Zeek logs: "
    out = [f"# portproof triage: `{c['file']}`", "",
           f"{size}{c['tcp_flows']:,} TCP flows, {c['http_requests']} HTTP requests, "
           f"{c['start']} to {c['end']}.", "", "## Servers ranked by combined signal", "",
           "| Score | Server | Names (DNS / SNI / Host) |", "|---:|---|---|"]
    for s in res["server_scores"]:
        names = [n for n in (s['server'].get('sni'),) if n] or s['server']['dns'] or [n for n in (s['server'].get('host'),) if n]
        out.append(f"| {s['score']} | {defang(s['server']['ip'])} | {', '.join(defang(n) for n in names) or '-'} |")
    out += ["", "## Findings", ""]
    if not res["findings"]:
        out.append("No findings.")
    for i, f in enumerate(res["findings"], 1):
        srv = f["server"]
        name = (defang(srv.get("sni") or "") or ", ".join(defang(n) for n in srv["dns"])
                or defang(srv.get("host") or "") or "-")
        out.append(f"**{i}. {f['type']}** ({f['severity']}, {', '.join(f['attack'])}): "
                   f"{f['client']} -> {defang(srv['ip'])}:{f['dport']} ({name})  ")
        out.append(f"{f['why']}  ")
        extra = {k: v for k, v in f.items() if k not in ("type", "severity", "attack", "client", "server", "dport", "why", "server_score")}
        out.append("`" + json.dumps(extra) + "`")
        out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", help="a .pcap/.pcapng file, or a directory of Zeek logs (conn/http/dns/ssl)")
    ap.add_argument("--json")
    ap.add_argument("--md")
    ap.add_argument("--allow", help="file of IPs / host suffixes to suppress from beaconing")
    ap.add_argument("--min-events", type=int, default=10)
    ap.add_argument("--max-cv", type=float, default=0.15, help="metronome test: max coefficient of variation")
    ap.add_argument("--beat-tol", type=float, default=0.3,
                    help="jitter test: tolerance around 1-3x the median gap (0.3 = +/-30%%; above 0.35 false positives start)")
    a = ap.parse_args()
    allow = []
    if a.allow:
        allow = [ln.strip() for ln in open(a.allow) if ln.strip() and not ln.startswith("#")]
    import os
    fn = analyse_zeek if os.path.isdir(a.source) else analyse
    res = fn(a.source, a.min_events, a.max_cv, allow, a.beat_tol)
    md = to_markdown(res)
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(res, fh, indent=2)
    if a.md:
        with open(a.md, "w") as fh:
            fh.write(md)
    print(md)


if __name__ == "__main__":
    main()
