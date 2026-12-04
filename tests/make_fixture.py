#!/usr/bin/env python3
"""Build a SYNTHETIC test capture that copies the *shape* of the Lucky Turkey traffic.

This is a test fixture only. It is not evidence and none of the report's
findings come from it. It exists so the Suricata rules and the detector can be
tested without the real PCAP, and so they keep being tested in CI.

Contents (all timestamps 2026-11-10 UTC):
  * DNS lookups for the delivery and C2 names plus benign names
  * PowerShell-UA HTTP GET to the delivery host (port 80), then GET /5555.mp4 by bare IP
  * NetSupport-style plaintext HTTP POSTs on TCP/443, one connection, ~60 s apart
  * Benign TLS on 443 with irregular timing (telemetry-like)
  * Benign TLS on 443 with a regular 300 s heartbeat (to test false-positive handling)
  * Benign browser HTTP GET on port 80
  * Two non-browser TLS downloads (~1.1 MB): one 2.1 s after the PowerShell request, one 40 min later\n  * Idle TLS session with Windows TCP keep-alives every 45 s (false-positive bait)
  * Jittered (45 s +/- 20 %) TLS beacon to a TEST-NET-3 address, one connection per check-in
"""
import random
import sys
from datetime import datetime, timezone

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, PcapWriter

random.seed(20261110)

HOST = "10.11.10.147"
HOST_MAC = "00:12:f0:e5:17:43"
GW_MAC = "20:e5:2a:b6:93:f1"
DNS_SRV = "10.11.10.10"
C2 = "93.152.209.36"
DELIVERY = "96.62.224.200"
BING = "23.219.89.37"
TELEM = "150.171.110.177"
HEARTBEAT = "52.96.10.20"
MSFT80 = "23.200.0.80"
JITTER_C2 = "203.0.113.50"
KEEPALIVE_SRV = "23.219.89.37"
NONBROWSER_DL = "198.51.100.20"   # TEST-NET-2, documentation-only
UPDATER_DL = "198.51.100.40"   # TEST-NET-3, documentation-only address

T0 = datetime(2026, 11, 10, 18, 21, 49, tzinfo=timezone.utc).timestamp()


class Tcp:
    """Minimal TCP session writer with consistent seq/ack so IDS reassembly works."""

    def __init__(self, w, sport, dst, dport):
        self.w, self.sport, self.dst, self.dport = w, sport, dst, dport
        self.cseq, self.sseq = random.randint(1, 2**31), random.randint(1, 2**31)

    def _c(self, t, flags, data=b""):
        p = (Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=self.dst) /
             TCP(sport=self.sport, dport=self.dport, flags=flags, seq=self.cseq, ack=self.sseq, window=64240))
        if data:
            p = p / Raw(data)
        p.time = t
        self.w.write(p)
        self.cseq += len(data) + (1 if "S" in flags or "F" in flags else 0)

    def _s(self, t, flags, data=b""):
        p = (Ether(src=GW_MAC, dst=HOST_MAC) / IP(src=self.dst, dst=HOST) /
             TCP(sport=self.dport, dport=self.sport, flags=flags, seq=self.sseq, ack=self.cseq, window=64240))
        if data:
            p = p / Raw(data)
        p.time = t
        self.w.write(p)
        self.sseq += len(data) + (1 if "S" in flags or "F" in flags else 0)

    def open(self, t):
        self.cseq -= 0
        p = (Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=self.dst) /
             TCP(sport=self.sport, dport=self.dport, flags="S", seq=self.cseq))
        p.time = t
        self.w.write(p)
        self.cseq += 1
        self._s(t + 0.03, "SA")
        self._c(t + 0.031, "A")

    def send(self, t, data):
        self._c(t, "PA", data)

    def reply(self, t, data=b""):
        self._s(t, "PA" if data else "A", data)

    def keepalive(self, t):
        """Windows TCP keep-alive: 1 byte at seq = next-1 (re-sends the last byte already acknowledged)."""
        p = (Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=self.dst) /
             TCP(sport=self.sport, dport=self.dport, flags="A", seq=self.cseq - 1, ack=self.sseq, window=64240) /
             Raw(b"\x00"))
        p.time = t
        self.w.write(p)

    def ack(self, t):
        self._c(t, "A")

    def close(self, t):
        self._c(t, "FA")
        self._s(t + 0.02, "FA")
        self._c(t + 0.021, "A")


def dns(w, t, name, ip, qid):
    q = (Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=DNS_SRV) / UDP(sport=50000 + qid, dport=53) /
         DNS(id=qid, rd=1, qd=DNSQR(qname=name)))
    q.time = t
    r = (Ether(src=GW_MAC, dst=HOST_MAC) / IP(src=DNS_SRV, dst=HOST) / UDP(sport=53, dport=50000 + qid) /
         DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, ttl=300, rdata=ip)))
    r.time = t + 0.02
    w.write(q)
    w.write(r)


BROWSER_CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8]
SCHANNEL_CIPHERS = [0xC02C, 0xC02B, 0xC030, 0xC02F, 0xC024, 0xC023, 0xC028, 0xC027, 0x009D, 0x009C]
CUSTOM_CIPHERS = [0xC02F, 0xC030, 0x009C]


def client_hello(sni, ciphers=None, alpn=b"h2", tls13=True):
    """A ClientHello with SNI, cipher list, optional ALPN and supported_versions, enough for protocol
    detection and a stable JA4. 'Browser' hellos use ALPN h2; non-browser clients omit ALPN."""
    ciphers = BROWSER_CIPHERS if ciphers is None else ciphers
    s = sni.encode()
    ext = (b"\x00\x00" + (len(s) + 5).to_bytes(2, "big") + (len(s) + 3).to_bytes(2, "big") +
           b"\x00" + len(s).to_bytes(2, "big") + s)
    ext += b"\x00\x0d\x00\x08\x00\x06\x04\x03\x08\x04\x04\x01"           # signature_algorithms
    ext += b"\x00\x0a\x00\x06\x00\x04\x00\x1d\x00\x17"                   # supported_groups
    if alpn:
        ext += (b"\x00\x10" + (len(alpn) + 3).to_bytes(2, "big") + (len(alpn) + 1).to_bytes(2, "big") +
                bytes([len(alpn)]) + alpn)
    if tls13:
        ext += b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"                       # supported_versions
    cs = b"".join(c.to_bytes(2, "big") for c in ciphers)
    body = (b"\x03\x03" + bytes(32) + b"\x00" + len(cs).to_bytes(2, "big") + cs + b"\x01\x00" +
            len(ext).to_bytes(2, "big") + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def tls_appdata(n):
    return b"\x17\x03\x03" + n.to_bytes(2, "big") + bytes(random.getrandbits(8) for _ in range(n))


def http_resp(ctype, body, server="Apache/2.4.58 (Ubuntu)"):
    return (f"HTTP/1.1 200 OK\r\nServer: {server}\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def ns_post(cmd_body):
    """NetSupport client request framing as observed in the real capture: bare LF line endings (not CRLF)
    and a space-padded Content-Length (e.g. 'Content-Length:    84')."""
    hdr = (f"POST http://{C2}/fakeurl.htm HTTP/1.1\nUser-Agent: NetSupport Manager/1.3\n"
           f"Content-Type: application/x-www-form-urlencoded\nContent-Length: {len(cmd_body):>5}\n"
           f"Host: {C2}\nConnection: Keep-Alive\n\n").encode()
    return hdr + cmd_body


class Collector(list):
    def write(self, pkt):
        self.append(pkt)


def main(out):
    w = Collector()
    qid = 1

    # 1. Delivery: DNS + PowerShell GET + bare-IP mp4 fetch (port 80)
    dns(w, T0 - 0.2, "vericheckusgo.com", DELIVERY, qid); qid += 1
    s = Tcp(w, 49801, DELIVERY, 80)
    s.open(T0)
    s.send(T0 + 0.1, b"GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) "
                     b"WindowsPowerShell/5.1.26100.971\r\nHost: vericheckusgo.com\r\nConnection: Keep-Alive\r\n\r\n")
    s.reply(T0 + 0.2, http_resp("text/html", b"<html><!-- synthetic placeholder --></html>"))
    s.ack(T0 + 0.21)
    s.close(T0 + 1)
    s = Tcp(w, 49802, DELIVERY, 80)
    s.open(T0 + 9.1)
    s.send(T0 + 9.2, f"GET /5555.mp4 HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\nHost: {DELIVERY}\r\n\r\n".encode())
    s.reply(T0 + 9.3, http_resp("video/mp4", b"\x00" * 512))
    s.close(T0 + 10)

    # 2. Benign browser HTTP on port 80
    s = Tcp(w, 49803, MSFT80, 80)
    s.open(T0 + 3)
    s.send(T0 + 3.1, b"GET /connecttest.txt HTTP/1.1\r\nUser-Agent: Microsoft NCSI\r\nHost: www.msftconnecttest.com\r\n\r\n")
    s.reply(T0 + 3.2, http_resp("text/plain", b"Microsoft Connect Test", server="Microsoft-IIS/10.0"))
    s.close(T0 + 4)

    # 3. C2: DNS, then one TCP/443 connection carrying plaintext HTTP POSTs
    t = T0 + 16.2
    dns(w, t, "dasiiiitt.com", C2, qid); qid += 1
    t += 1.6
    c2 = Tcp(w, 49810, C2, 443)
    c2.open(t)
    # Body sizes as measured on the real capture: POLL 22 B, then 84 B and 250 B, then a 36 B heartbeat x122.
    poll = b"CMD=POLL\nINFO=1\nACK=1\n"                                   # 22 bytes
    heartbeat = b"CMD=ENCD\nES=1\nDATA=" + bytes(random.getrandbits(8) for _ in range(17))  # 36 bytes
    c2.send(t + 0.2, ns_post(poll))
    c2.reply(t + 0.4, b"HTTP/1.1 200 OK\r\nServer: NetSupport Gateway/1.92 (Windows NT)\r\n"
                      b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 40\r\n\r\n" + b"CMD=ENCD\nES=1\nDATA=" + b"\x01" * 21)
    c2.send(t + 0.6, ns_post(b"CMD=ENCD\nES=1\nDATA=" + b"\x02" * 65))
    c2.reply(t + 0.8, b"HTTP/1.1 200 OK\r\nServer: NetSupport Gateway/1.92 (Windows NT)\r\n"
                      b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 40\r\n\r\n" + b"CMD=ENCD\nES=1\nDATA=" + b"\x03" * 21)
    c2.send(t + 0.9, ns_post(b"CMD=ENCD\nES=1\nDATA=" + b"\x04" * 231))
    c2.reply(t + 0.95)
    bt = t + 0.9
    for _ in range(122):
        bt += 60.0 + random.uniform(0.0, 0.3)
        c2.send(bt, ns_post(heartbeat))
        c2.reply(bt + 0.05)
    c2_end = bt

    # 4. Benign TLS on 443, irregular telemetry-style bursts
    tt = T0 + 30
    sport = 49900
    while tt < c2_end:
        s = Tcp(w, sport, TELEM, 443); sport += 1
        s.open(tt)
        s.send(tt + 0.05, client_hello("v10.events.data.microsoft.com"))
        s.reply(tt + 0.1, tls_appdata(random.randint(800, 3000)))
        for k in range(random.randint(1, 4)):
            s.send(tt + 0.2 + k * 0.1, tls_appdata(random.randint(200, 6000)))
        s.close(tt + 1)
        tt += random.choice([5, 12, 30, 45, 45, 90, 180, 240]) + random.uniform(0, 20)

    # 5. Benign TLS on 443, regular 300 s keep-alive on one connection (false-positive bait)
    hb = Tcp(w, 49990, HEARTBEAT, 443)
    hb.open(T0 + 40)
    hb.send(T0 + 40.1, client_hello("outlook.office365.com"))
    hb.reply(T0 + 40.2, tls_appdata(1500))
    ht = T0 + 40.2
    while ht + 300 < c2_end:
        ht += 300 + random.uniform(-1.5, 1.5)
        hb.send(ht, tls_appdata(random.choice([95, 95, 96])))
        hb.reply(ht + 0.04, tls_appdata(60))

    # 5b. Jittered C2-like beacon over real TLS on 443: new connection each time,
    #     45 s +/- 20 % with ~10 % missed beats. TEST-NET-3 address (203.0.113.0/24),
    #     so it can never be confused with a real indicator. Suricata content rules
    #     cannot see this; it exists to test portproof's jitter-tolerant scoring.
    jt = T0 + 50
    sport = 51000
    while jt < c2_end:
        s = Tcp(w, sport, JITTER_C2, 443); sport += 1
        s.open(jt)
        s.send(jt + 0.05, client_hello("cdn-sync-check.example", CUSTOM_CIPHERS, alpn=None, tls13=False))
        s.reply(jt + 0.1, tls_appdata(120))
        s.send(jt + 0.2, tls_appdata(310))
        s.close(jt + 0.5)
        jt += 45 * random.uniform(0.8, 1.2) * (2 if random.random() < 0.1 else 1)

    # 5c. Idle TLS session kept open with Windows-style TCP keep-alives: a 1-byte segment re-sending the last
    #     acknowledged byte (seq = next-1) every 45 s. Found on the real capture (Bing, Azure Front Door);
    #     a beacon detector that counts these as messages raises false positives on every idle session.
    ka = Tcp(w, 49996, KEEPALIVE_SRV, 443)
    ka.open(T0 + 60)
    ka.send(T0 + 60.1, client_hello("www.bing.com"))
    ka.reply(T0 + 60.2, tls_appdata(3000))
    kt = T0 + 60.2
    while kt + 45 < c2_end:
        kt += 45.0 + random.uniform(0, 0.05)
        ka.keepalive(kt)
        ka._s(kt + 0.03, "A")

    # 5d. Non-browser TLS downloads (JA4 differs from the browser's). One starts 2.1 s after the PowerShell
    #     request (as python.org did in the real capture, where the Windows TLS stack fetched 11 MB);
    #     one runs 40 minutes later with no scripted request nearby (an updater-like decoy).
    for start, ip, name in ((T0 + 2.1, NONBROWSER_DL, "downloads.example.org"),
                            (T0 + 2400, UPDATER_DL, "updates.example.net")):
        s = Tcp(w, 52000 + int(start) % 1000, ip, 443)
        s.open(start)
        s.send(start + 0.05, client_hello(name, SCHANNEL_CIPHERS, alpn=None, tls13=False))
        for k in range(12):
            s.reply(start + 0.1 + k * 0.01, tls_appdata(1400))
        s.reply(start + 0.3, b"")
        for k in range(120):
            s._s(start + 0.4 + k * 0.005, "PA", b"\x17\x03\x03" + (9000).to_bytes(2, "big") + bytes(9000))
        s.close(start + 2)

    # 6. Benign Bing over TLS, single burst
    dns(w, T0 + 5, "www.bing.com", BING, qid); qid += 1
    s = Tcp(w, 49995, BING, 443)
    s.open(T0 + 5.1)
    s.send(T0 + 5.2, client_hello("www.bing.com"))
    s.reply(T0 + 5.3, tls_appdata(4000))
    s.close(T0 + 6)
    w.sort(key=lambda p: float(p.time))
    pw = PcapWriter(out, sync=True)
    for p in w:
        pw.write(p)
    pw.close()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "synthetic_lucky_turkey_shape.pcap")
