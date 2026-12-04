# Wireshark PCAP Analysis — NetSupport RAT Infection ("The Lucky Turkey") — v2.3 (verified on the real capture, JA4 added)

**Analyst:** Sai Vivek Rangaraju  **v1:** 3 December 2026  **v2.2:** 3 December 2026 (review, tested detections, new tool, CI, every OPEN item re-measured on the real capture)  
**Sample:** Malware-Traffic-Analysis.net traffic analysis exercise, 2026-11-10 — "The Lucky Turkey" (NetSupport RAT)  
**Verdict:** CONFIRMED NETSUPPORT RAT INFECTION — plaintext HTTP C2 beaconing every 60 seconds to 93.152.209[.]36:443, on a host that fetched its loader from vericheckusgo[.]com with PowerShell minutes earlier.

<div class="box" markdown="1">

**What changed in v2, v2.1, v2.2 and v2.3**

1. **Detections are now tested, not just written.** The v1 Suricata rules, as printed (one option per line), **do not load**: Suricata 7.0.3 rejects them with a parse error and raises 0 alerts. Rewritten one per line, they load and fire. The rule set grows from 2 rules to 7, including three behaviour rules that don't depend on any IOC.
2. **v1 Splunk query 2 could not have caught this infection.** It counted 60-second buckets in Zeek `conn.log`, which logs one row per *connection* when it closes. This C2 was one connection for 2h02m, so it gives one row and never reaches 20 intervals. It is rebuilt on per-request `http.log` data, and the `dest_port=443` filter (which contradicted this report's own lesson) is gone.
3. **MITRE mapping corrected.** Added **T1571 Non-Standard Port**, the technique that matches this report's headline finding. Replaced T1027 with T1132 Data Encoding. T1219 uses its current name, *Remote Access Tools*.
4. **New tool, `portproof`:** an IOC-free PCAP triage script that turns the report's three lessons (port ≠ protocol, regularity is a signal, browsers don't identify as PowerShell) into code. It ships with regression tests.
5. **One-command re-verification** (`verify_real_pcap.sh`) re-measures the report's numbers on the real capture. **(v2.2) It has now been run: every OPEN item is closed (Steps 2–6, Sections 5.5 and 6.4).**
6. **Real-world context added** (Section 8): where this attack chain sits in 2025–26 threat data, and what problem this work addresses.
7. **(v2.1) `portproof` catches jittered beacons and reads Zeek logs.** Tested detection is 100% up to ±30% interval jitter, with 0% false positives on four non-beacon timing models (Section 6.2). It also runs on a directory of Zeek logs, such as Security Onion's.
8. **(v2.1) Everything is a repository with CI:** every push re-runs the Suricata exact-count check (8 checks), the `portproof` regression suite and the beacon simulation. *(Count as of v2.3: 27 checks, plus 5 that run on the real capture when it is supplied: 32 in total, all passing in a live run on 4 December 2026.)*
9. **(v2.2) Real-capture run.** The capture hash matches. All 7 Suricata rules produce exactly the predicted alerts and none on ~30,000 legitimate packets. `portproof` found **two bugs** that the fixture had hidden (TCP keep-alives counted as beacons; NetSupport's non-standard HTTP not parsed). Both are fixed and regression-tested, and it now flags exactly two servers (C2 and delivery) across 231 flows. Two v1 figures were wrong and are corrected (the request and body sizes, and the HTTP request count); one was correct but incomplete (the ad-host packet count counted only one direction). One finding is new: a ~6 MB download hidden behind Encrypted Client Hello (Step 3).
10. **(v2.3) TLS client fingerprints (JA4) added and checked against Wireshark: 122 of 122 real ClientHellos match.** They change one conclusion: the 11.5 MB python.org download was **not made by the browser**. Its fingerprint is the Windows system TLS stack, and it started 2.1 s after the PowerShell fetch, between the two delivery downloads. It is reclassified from "background" to "possibly part of the delivery chain" (Step 5). **Screenshots A–H were taken in Wireshark on the real capture**, and doing so exposed two wrong v2 display filters (Section 4).
11. **Small fixes:** the DNS timing (now split into resolver delay and connect delay); the SMB count explained; the "/fakeurl.htm is reused" recommendation now cites a source; the Wireshark filters in Section 4 can be pasted as written.

</div>

**Sample source (PCAP):** https://malware-traffic-analysis.net/2026/11/10/2026-11-10-traffic-analysis-exercise.pcap.zip (29,164,065 bytes; password scheme `infected_20261110`)  
**Published answers:** https://malware-traffic-analysis.net/2026/11/10/page2.html  
**Sample SHA-256 (PCAP):** `b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533` (zip `315c1d40…5fbfa5`, answers PDF `6155485d…bdf44ff`)

**Safety note:** the PCAP is a capture file, not live malware. Nothing was extracted, executed or detonated, and no malicious host was contacted. Attacker indicators in prose are defanged (`[.]`, `hxxp`). Detection rules and code contain the literal strings they must match, because a defanged string can't match anything.

## Evidence status legend

Every number in this report carries one of these statuses:

| Status | Meaning |
|---|---|
| **VERIFIED (v1)** | Measured on the real PCAP in v1 by scapy, and cross-checked with tshark |
| **TESTED (v2)** | Detection logic executed in v2 against a synthetic fixture with the same traffic shape (Section 5.5). This proves the rules load and match the right traffic; it is not evidence about the real capture |
| **VERIFIED (v2.2)** | Re-measured on the real capture with tshark in v2.2 (`verify_real_pcap.sh`); replaces the earlier OPEN status, of which none remain |
| **TESTED (real)** | Detection logic executed against the real capture in v2.2 |
| **INFERENCE** | Best-supported reading of the timing, not proven from the capture |
| **ATTRIBUTED** | Taken from the published answers or a cited source, not checked by me |

## 1. Objective

Analyse a real, publicly documented infection PCAP end to end and answer five questions with evidence, not by copying the answer key:

1. What is the infected host, and who is logged on?
2. How did the infection arrive: what is the first observable malicious step, and what came before it?
3. What does the command-and-control channel look like: protocol, timing, volume, and what the attacker can do with it?
4. What else in the capture is noise, and what is genuinely suspicious?
5. What detection would catch this infection, or the next one like it, at the network layer?

**v2 adds a sixth:** can the lessons from this one capture be turned into a reusable, tested detector for the *next* infection, the one with a different domain, IP and User-Agent?

## 2. Tools

| Tool | Use |
|---|---|
| Python 3.12 + scapy 2.8.0 | v1 primary analysis; v2 `portproof` tool and synthetic fixture |
| tshark (Wireshark 4.2.2 CLI) | Cross-check of every headline number; `verify_real_pcap.sh` |
| **Suricata 7.0.3** (new in v2) | Rules executed in offline PCAP mode (`suricata -r`); alerts read from `eve.json` |
| Manual TLS ClientHello parser | SNI extraction (scapy's TLS layer failed to import in v1's environment) |
| MITRE ATT&CK (Enterprise) | Technique mapping, checked against current technique names in v2 |
| Malware-Traffic-Analysis.net answers | Cross-check target, read only after the analysis |

No payload was extracted, and no indicator was submitted to VirusTotal or any live service. The VirusTotal finding about the HTML page's script comes from the published answers and is labelled ATTRIBUTED wherever it appears.

## 3. Investigation

### Step 1 — Sample and shape — VERIFIED (v1)

The extracted PCAP is 31,077,208 bytes: 30,182 packets from 2026-11-10 18:19:52.691 to 20:24:53.906 UTC (7,501.2 s). Protocol hierarchy (`tshark -z io,phs`): TCP 28,933 frames · UDP 996 · TLS 4,321 · HTTP 155 · DNS 408 · Kerberos 54 · SMB2 549 · LDAP 251 · DHCP 4. Environment: LAN 10.11.10[.]0/24, domain theluckyturkey[.]com, DC 10.11.10[.]10, gateway 10.11.10[.]1.

### Step 2 — Infected host and user — VERIFIED (v1)

DHCP (18:19:52.691–.747) identifies **DESKTOP-5OMVI3L, 10.11.10[.]147, MAC 00:12:f0:e5:17:43**. The machine logs on (Kerberos `desktop-5omvi3l$`) at 18:19:56. There is no NTLMSSP anywhere in the capture, because SMB authenticates with Kerberos. *(VERIFIED v2.2: v1's "948 SMB packets" is every TCP/445 packet including bare ACKs. 718 of them carry payload; 549 are dissected as SMB2 frames; NTLMSSP = 0. Both of v1's numbers were right; they just counted different things.)*

The user, **edward.winslow**, appears only after TCP reassembly. The filter `kerberos.CNameString contains "edward"` matches 9 frames, and a raw byte search finds 7 DC→host packets at 18:20:14. A per-packet scan misses it, which is a lesson in itself: tool choice changes what you can see.

### Step 3 — DNS — VERIFIED (v1); lure = INFERENCE

There are 408 DNS frames, mostly Windows, Edge and Microsoft traffic, plus 38 NXDOMAIN WPAD lookups (normal auto-discovery noise). These names stand out:

| Domain | First query | Resolves to | Assessment |
|---|---|---|---|
| crownherliving[.]com | 18:20:43.049 | 66.223.49[.]89 | Ad domain, burst — likely lure (INFERENCE) |
| wuntred[.]com | 18:20:43.701 | 104.21.42[.]198 | Ad domain, same burst |
| adsmanagertgo[.]click | 18:20:44.166 | 172.67.217[.]8 | Ad domain, same burst |
| manageradsforsites[.]com | 18:20:44.480 | 104.21.68[.]221 | Ad domain; 442 packets sent to it, **4,206 (~6 MB) received from it** (see below) |
| **vericheckusgo[.]com** | 18:21:49.712 | 96.62.224[.]200 | **Delivery** |
| **dasiiiitt[.]com** | 18:22:05.893 | 93.152.209[.]36 | **C2** |

**The ~6 MB behind Encrypted Client Hello (new in v2.2, VERIFIED).** v1 reported 442 packets to 104.21.68[.]221. That count is correct for the packets the host *sent*, but it left out the other direction: 4,206 packets came back (4,648 in total). One TLS connection received **6,080,043 bytes between 18:20:45 and 18:20:55**, about 64 s before the PowerShell fetch, then idled for 400 s. The ClientHello's visible SNI is `cloudflare-ech.com`, which means **Encrypted Client Hello (ECH)**: the real hostname is encrypted, and only the DNS lookup ties this IP to manageradsforsites[.]com. What those 6 MB were (heavy ad media, the lure page, something else) **can't be determined from the capture**, so it is recorded as unexplained and not attributed to the infection. The detection lesson is real either way: with ECH, SNI-based filtering and logging see only the provider's cover name, and the DNS log becomes the only place the name survives.

All four ad domains are queried within about 1.5 s, right after browsing starts. The TLS content isn't visible, so their role as the lure is inference. *v2 note:* the delivery name "vericheck…" plus a PowerShell fetch about a minute after an ad burst fits the **ClickFix** pattern, in which a fake verification page tells the user to paste a PowerShell command (Section 8). That fit is consistent with the capture but not proven by it.

### Step 4 — HTTP delivery — VERIFIED (v1); payload role = ATTRIBUTED

| Time (UTC) | Request | User-Agent | Response |
|---|---|---|---|
| 18:21:49.930 | GET hxxp://vericheckusgo[.]com/ | `Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.9711` | 200, text/html, 15,995 B |
| 18:21:59.047 | GET hxxp://96.62.224[.]200/5555.mp4 | `Mozilla/5.0` (no browser tokens) | 200, video/mp4, 6,045,311 B |

*(VERIFIED v2.2: the build number ends `.9711`; v1 printed `.971`. The capture holds **139** HTTP requests: 125 C2 POSTs plus 14 others, mostly Windows Update and connectivity checks. v1's "only 15 HTTP requests" undercounted.)*

**PowerShell, not a browser, fetched the delivery page.** That is the first directly observable malicious step. The 6 MB `.mp4` looked like the payload at first. The published answers say the malicious component is the script in the HTML page and the mp4 isn't malicious on its own (ATTRIBUTED; not extracted or checked by me). *v2 note:* the mp4 request's bare `Mozilla/5.0` User-Agent is a second weak signal. Real browsers append platform and engine tokens, and `portproof` flags it at medium severity.

### Step 5 — The python.org download — VERIFIED; role = INFERENCE (reclassified in v2.3)

At 18:21:52–58 the host pulled 11,513,163 bytes from 167.82.48[.]223 (SNI www.python.org). v1 and v2 recorded this as background activity. **TLS client fingerprints (JA4, v2.3) show the browser didn't make it:**

| Evidence | Value |
|---|---|
| Fingerprint of the python.org download | `t12d180700_4b22cbed5bed_2dae41c691ec`: TLS 1.2, no ALPN |
| Same full fingerprint elsewhere in the capture | `client.wns.windows.com`, the Windows notification service, i.e. the **Windows system TLS stack** (schannel) |
| The Edge browser's fingerprint | `t13d1516h2_8daaf6152771_*` on every browser flow, ALPN h2. Not this one |
| Every new outbound TCP connection 18:21:49–18:22:07 | delivery fetch (18:21:49.76) → **python.org (18:21:52.07)** → `5555.mp4` (18:21:58.88) → C2 (18:22:07.51) |

So a non-browser Windows client downloaded 11 MB from python.org **2.1 s after the PowerShell fetch** and **between the two delivery downloads**. PowerShell 5.1's own web cmdlets use the Windows TLS stack. ClickFix chains are documented doing exactly this: Microsoft reported a variant that installs a legitimate, signed Python runtime directly from python.org ([SC Media](https://www.scworld.com/news/microsoft-identifies-terminalfix-campaign-spreading-python-reverse-tunnel)).

**Assessment (INFERENCE):** the download is **possibly part of the delivery chain**, not background. The capture can't show which process made it or what ran afterwards. That needs the host (PowerShell logs, a Python install under the user profile). The traffic is encrypted, and python.org is legitimate, so it is not an IOC to block. It is a **hunting lead**: Python downloaded by a non-browser client right after a scripted request.

### Step 6 — The C2 channel: port 443, but not TLS — VERIFIED (v1)

- **DNS timing (VERIFIED v2.2):** query 18:22:05.893 → the DC's answer 18:22:07.497 (**1.604 s resolver delay**) → first SYN 18:22:07.509, **12 ms after the answer**. v1's "1.6 s" was measured from the query. The 12 ms is the more telling figure: an automated client connecting the instant it has an address.
- **One TCP connection** (stream 132) runs until the last POST at 20:24:25.096: 2h02m, 256 packets.
- **Plaintext HTTP**: the first client payload is `POST http://93.152.209.36/fakeurl.htm HTTP/1.1` with `User-Agent: NetSupport Manager/1.3`. There's no ClientHello, no SNI and no certificate. **Wireshark corroborates this independently:** its Expert Info raises *"Unencrypted HTTP protocol detected over encrypted port, could indicate a dangerous misconfiguration"* on exactly 127 packets, the 125 POSTs and the 2 replies, and on nothing else in the capture (screenshots B, H).
- **Non-standard HTTP framing (new in v2.2):** NetSupport's requests end lines with a bare `\n` instead of `\r\n`, and pad the length header (`Content-Length:    84`). No browser or mainstream HTTP library does either, so the framing is a detection signal in its own right. It also broke `portproof`'s first parser (Section 6.4).
- **125 POSTs**: 1× `CMD=POLL`, then 124× `CMD=ENCD`. After the first second, they come every 60.0–60.3 s (median 60.1 s).
- **The server answered twice** (`Server: NetSupport Gateway/1.92 (Windows NT)`), then only ACKed for two hours.
- **No bulk exfiltration**: the C2 upload is beacon-sized. The largest uploads are Microsoft telemetry and Google.

**Request size — VERIFIED (v2.2), and v1 corrected.** Per POST, measured with tshark:

| Request | Count | TCP payload (header + body) | Body (Content-Length) |
|---|---:|---:|---:|
| `CMD=POLL` (first) | 1 | 218 B | 22 B |
| `CMD=ENCD`, initial exchange | 2 | 280 B and 446 B | 84 B and 250 B |
| `CMD=ENCD` heartbeat | **122** | **232 B** | **36 B** |

v1's "252-byte body" was wrong: the heartbeat body is **36 bytes** in a 232-byte request, and v1's "218 bytes" for the POLL was the whole request, not the body. v1's 36,172 client→C2 bytes is correct as **frame** bytes (including Ethernet/IP/TCP headers); the HTTP payload total is 29,248 B. The finding itself stands: one identical request, 122 times.

### Step 7 — Timeline (UTC, 2026-11-10)

| Time | Event |
|---|---|
| 18:19:52 | Capture starts; DHCP: DESKTOP-5OMVI3L gets 10.11.10[.]147 |
| 18:19:56 | Machine logon (Kerberos `desktop-5omvi3l$`) |
| 18:20:14 | User logon, `edward.winslow` |
| 18:20:43–44 | DNS + TLS burst to four ad domains (likely lure — INFERENCE) |
| 18:20:45–55 | ~6 MB received from 104.21.68[.]221 (manageradsforsites[.]com) over TLS with Encrypted Client Hello; content unknown, not attributed |
| 18:21:49 | **PowerShell UA** GET vericheckusgo[.]com/ → 16 KB HTML |
| 18:21:52–58 | 11.5 MB python.org download by a **non-browser** Windows TLS client (JA4), 2.1 s after the PowerShell fetch; possibly part of the chain (INFERENCE) |
| 18:21:59 | GET /5555.mp4 from 96.62.224[.]200 → 6,045,311 B |
| 18:22:05.893 | DNS dasiiiitt[.]com → 93.152.209[.]36 |
| 18:22:07.509 | First SYN to 93.152.209[.]36:443 — **NetSupport C2 starts** |
| 18:22:07–08 | Gateway replies twice, then ACKs only |
| 18:22:08–20:24:25 | 60-second `CMD=ENCD` beacons, same TCP stream, 125 POSTs total |
| 20:24:53 | Capture ends |

### Step 8 — Cross-check against the published answers

| Published answer | Finding | Match |
|---|---|---|
| NetSupport traffic starts 18:22:07 UTC | First SYN 18:22:07.509 | ✅ exact |
| IP 10.11.10[.]147 | DHCP + all traffic | ✅ exact |
| Host DESKTOP-5OMVI3L | DHCP, DNS, NetBIOS | ✅ exact |
| MAC 00:12:f0:e5:17:43 | DHCP chaddr / Ethernet src | ✅ exact |
| User edward.winslow | Kerberos filter + reassembly | ✅ exact |
| HTML script malicious; mp4 not | Not re-verified | ⚠️ ATTRIBUTED |

**Disagreements with the answer key: none.** Found here but not in the key: the 60-second beacon and its regularity, the PowerShell User-Agent, the ad-domain burst, the python.org download by a non-browser client between the two delivery fetches (JA4, v2.3), the server going silent, and the HTTP-on-443 channel. **Disagreements inside v1 itself**, found in the v2 review and settled on the real capture in v2.2: the request and body sizes (v1 wrong), the SMB count (v1 right, counted differently), the HTTP request total (v1 undercounted), the ad-host packet count (v1 correct for one direction only; it missed the ~6 MB coming back), and the PowerShell build number (v1 truncated). None of these changes the verdict. All are corrected above.

## 4. Evidence and screenshots

v1's evidence files (raw PCAP, tshark protocol hierarchy, HTTP list, Kerberos filter output, NetSupport POST count, scapy scripts and outputs) are in the original working folder. v2 adds `detection/lucky_turkey.rules`, `tool/portproof.py`, `tests/`, `verify_real_pcap.sh` and (v2.1) a CI workflow; the v1 rules are kept under `detection/v1_for_reference/`, including the multi-line form that fails to load.

**Screenshots (v2.3): taken in Wireshark 4.2.2 on the real capture.** The real Wireshark GUI ran headless (Xvfb), opened the published capture and applied the filters below; the screenshots are cropped but otherwise unedited. Gallery with captions: [`screenshots/`](screenshots/README.md).

| # | What it shows | Wireshark display filter | File |
|---|---|---|---|
| A | Protocol hierarchy | Statistics → Protocol Hierarchy | [A](screenshots/A-protocol-hierarchy.png) |
| B | C2 POST in plain text on port 443. **Wireshark's own Expert Info flags it: "Unencrypted HTTP protocol detected over encrypted port"** | `ip.addr == 93.152.209.36 && http.request` | [B](screenshots/B-c2-post-plaintext-on-443.png) |
| C | Follow TCP Stream of the C2: **"125 client pkt(s), 2 server pkt(s)"** | `tcp.stream eq 132` → Analyze → Follow → TCP Stream | [C](screenshots/C-follow-tcp-stream-c2.png), [C2](screenshots/C2-c2-stream-server-goes-quiet.png) |
| D | Beacon rhythm: 60.0–60.3 s between check-ins | `ip.dst == 93.152.209.36 && http.request` + a "delta time displayed" column | [D](screenshots/D-beacon-60s-spacing.png) |
| E | PowerShell delivery and the mp4 fetch | `http.user_agent contains "PowerShell" \|\| http.request.uri contains "5555.mp4"` | [E](screenshots/E-powershell-delivery.png) |
| F | Logged-on user | `kerberos.CNameString contains "edward"` + a CNameString column | [F](screenshots/F-kerberos-user-edward-winslow.png) |
| G | Delivery and C2 DNS lookups | `dns.qry.name in {"dasiiiitt.com", "vericheckusgo.com"}` | [G](screenshots/G-dns-delivery-and-c2.png) |
| H | "443 is not TLS" in one filter: Wireshark's expert flag matches **exactly 127 packets**, the 125 C2 POSTs + 2 gateway replies | `_ws.expert.message contains "Unencrypted HTTP"` | [H](screenshots/H-wireshark-expert-unencrypted-http-on-443.png) |

Two filters from v2 were **wrong**, and running them in Wireshark exposed both:

- **G:** the space-separated set syntax `{"a" "b"}` is rejected by Wireshark 4.2. Set members need commas.
- **H:** `tcp.port == 443 && !tls && tcp.len > 0` does *not* isolate the C2. In Wireshark's two-pass view it also matches thousands of TLS continuation segments (python.org, Cloudflare) and the keep-alives. The expert-info filter replaces it.

**Protocol counts depend on the pass:** the GUI's Protocol Hierarchy shows 4,095 TLS frames, while the v1 table (tshark single-pass) says 4,321. `tshark -2` (two-pass, like the GUI) also gives 4,095. Reassembled segments are attributed differently; both are correct for their mode.

## 5. Detection

### 5.1 Suricata rules — TESTED (v2)

`detection/lucky_turkey.rules` (Suricata 7). **One rule per line.** v1 printed each rule across several lines, and Suricata 7.0.3 rejects that form: *"Signature missing required value sid"*, 0 rules loaded, 0 alerts. That failure was reproduced in v2.

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LT MALWARE NetSupport RAT C2 - POST fakeurl.htm with NetSupport Manager UA"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/fakeurl.htm"; endswith; http.user_agent; content:"NetSupport Manager"; startswith; classtype:trojan-activity; sid:1000001; rev:2;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LT MALWARE NetSupport Gateway server banner in response"; flow:established,to_client; http.server; content:"NetSupport Gateway"; startswith; classtype:trojan-activity; sid:1000003; rev:1;)
alert dns $HOME_NET any -> any any (msg:"LT MALWARE DNS lookup for NetSupport C2 domain dasiiiitt.com"; dns.query; content:"dasiiiitt.com"; nocase; endswith; classtype:trojan-activity; sid:1000002; rev:2;)
alert dns $HOME_NET any -> any any (msg:"LT MALWARE DNS lookup for delivery domain vericheckusgo.com"; dns.query; content:"vericheckusgo.com"; nocase; endswith; classtype:trojan-activity; sid:1000004; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET 443 (msg:"LT POLICY Plaintext HTTP request on TCP/443 (port/protocol mismatch)"; flow:established,to_server; http.method; content:!"CONNECT"; threshold:type limit, track by_src, count 1, seconds 3600; classtype:policy-violation; sid:1000010; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LT HUNT Outbound HTTP with Windows PowerShell User-Agent"; flow:established,to_server; http.user_agent; content:"WindowsPowerShell/"; classtype:policy-violation; sid:1000011; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LT HUNT NetSupport-style form body CMD=POLL/ENCD"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:"CMD="; startswith; pcre:"/^CMD=(POLL|ENCD)/"; classtype:trojan-activity; sid:1000012; rev:1;)
```

(The shipped file also carries `metadata:mitre_technique …` on each rule.)

**Why rules 1000010–1000012 matter:** they don't depend on this campaign's domains or IPs. 1000010 catches *any* plaintext HTTP on 443, the class of mistake this report is about. 1000011 catches PowerShell fetching from the internet, the delivery step that ClickFix campaigns rely on. 1000012 catches the NetSupport command protocol even if the URI and User-Agent change. Two things were confirmed in testing: Suricata identifies HTTP on 443 by content, not port, and `http.uri` matches `/fakeurl.htm` even when the request line carries an absolute URL.

### 5.2 Splunk — v1 query 1 (high confidence), field names corrected

v1 used `values(host)`. In Splunk, `host` is the *log source* host, not the HTTP Host header, so the result would have been wrong without any error. This version is written against CIM Web fields so it works with Zeek, Suricata or proxy data mapped to CIM:

```
index=network tag=web (uri_path="/fakeurl.htm" OR http_user_agent="NetSupport Manager*")
| stats count min(_time) AS first_seen max(_time) AS last_seen values(dest) AS c2 values(dest_port) AS ports values(site) AS sites by src, http_user_agent, uri_path
| eval duration_min=round((last_seen-first_seen)/60,1)
| sort -count
```

### 5.3 Splunk — beaconing hunt (rebuilt)

Each POST is its own event, so the beacon is visible even when it rides one long connection:

```
index=network tag=web http_method=POST
| sort 0 src dest _time
| streamstats current=f last(_time) AS prev by src dest
| eval gap=_time-prev
| where gap>=2
| stats count AS posts avg(gap) AS mean_gap stdev(gap) AS sd_gap values(dest_port) AS ports values(http_user_agent) AS uas by src dest
| where posts>=20 AND sd_gap<5
| eval cv=round(sd_gap/mean_gap,4)
| sort cv
```

The ranking measure is the coefficient of variation: lower means more machine-like. Updaters and telemetry also beacon, so this stays a **hunting query** that needs an allowlist. Its maths is the same as `verify_real_pcap.sh` step 4 and `portproof`'s beacon check, both of which were executed. **The SPL itself has not been run in a Splunk instance.**

### 5.4 Splunk — port/protocol mismatch (new; Zeek only)

Zeek identifies protocols from content, so an `http.log` record on a TLS port *is* plaintext HTTP on that port:

```
index=network sourcetype="zeek:http" dest_port IN (443, 8443, 993, 995, 465)
| stats count min(_time) AS first_seen values(user_agent) AS uas values(uri) AS uris by src_ip, dest_ip, dest_port
```

Field names follow the Splunk Add-on for Zeek; adjust to your mapping.

### 5.5 How the detections were tested

The real PCAP couldn't be fetched into the v2 environment (the site was blocked by the sandbox network allowlist). So v2 built a **synthetic fixture**, `tests/make_fixture.py`, that copies the observed shape: PowerShell GET to the delivery host, bare-IP mp4 fetch, DNS lookups, 125 NetSupport-style POSTs on one TCP/443 connection about 60 s apart, plus **decoys** (irregular TLS telemetry on 443, a perfectly regular 300 s TLS heartbeat to an Office 365 name, a port-80 browser request, and in v2.1 a jittered TLS beacon to a documentation-only address).

| Rule | Alerts on fixture | Fired on |
|---|---:|---|
| 1000001 NetSupport C2 POST | 125 | C2 only |
| 1000002 / 1000004 DNS | 1 / 1 | C2 / delivery lookups |
| 1000003 Gateway banner | 2 | C2 replies |
| 1000010 HTTP on 443 | 3 (rate-limited, 1/h) | C2 only |
| 1000011 PowerShell UA | 1 | Delivery only |
| 1000012 CMD= body | 125 | C2 only |
| **Any rule on the decoys** | **0** | — |

**What this proves:** the rules load, match the intended traffic, and stay quiet on the decoys. **What it does not prove:** a false-positive rate on a real network.

**On the real capture — TESTED (real), v2.2.** Suricata 7.0.3, `suricata -r` on the exercise PCAP (SHA-256 `b52bd2a4…b61533`, matches):

| Rule | Alerts | Fired on | First alert (UTC) |
|---|---:|---|---|
| 1000001 NetSupport C2 POST | 125 | 93.152.209[.]36:443 only | 18:22:07.908 |
| 1000002 DNS dasiiiitt | 1 | the query | 18:22:05.893 (2.0 s before the C2 alert) |
| 1000003 Gateway banner | 2 | C2 replies | 18:22:07.908 |
| 1000004 DNS vericheckusgo | 1 | the query | 18:21:49.712 |
| 1000010 HTTP on 443 | 3 (1 per hour) | C2 only | 18:22:07.908 |
| 1000011 PowerShell UA | 1 | delivery only | 18:21:50.091 |
| 1000012 CMD= body | 125 | C2 only | 18:22:07.908 |

The counts are **identical to the fixture's**, and **no rule fired on any of the ~30,000 legitimate packets**: AD/Kerberos/SMB, Windows Update over HTTP, telemetry, Google, Bing, the 11.5 MB python.org download, the ECH download. For comparison, the v1 rules run as printed: **0 alerts** (they don't load). One capture isn't a false-positive rate, but it is a clean first data point on real Windows enterprise traffic. The earliest alert in the chain is the delivery-domain DNS rule, **18 s before the C2 starts**.

## 6. `portproof` — turning the lessons into a reusable detector (new)

### 6.1 Design and results

Every signal in this report's v1 detections is campaign-specific: a domain, an IP, a URI, a User-Agent. The next NetSupport campaign changes all four. `portproof` looks only for behaviour:

| Signal | How it is measured | Lesson it encodes |
|---|---|---|
| Port/protocol mismatch | Classifies the first client payload of each TCP flow (TLS record, HTTP method, SSH banner…) and compares it with the port's expected protocol | A port number is not a protocol |
| Beaconing | Groups client messages per client→server:port *across connections* and drops start-up bursts. Two tests: **metronome** (coefficient of variation ≤ 0.15) and **on-beat** (≥ 80% of gaps within ±30% of 1×, 2× or 3× the median gap, which tolerates jitter and missed check-ins) | Regularity is itself a signal, even when it's blurred on purpose |
| Scripted HTTP client | User-Agent patterns for PowerShell, curl, wget, Python, certutil, Go, NetSupport, and a bare `Mozilla/5.0` | Browsers don't identify as PowerShell |
| Non-standard HTTP framing (v2.2) | Request lines ending in bare LF instead of CRLF | Malware clients rarely speak HTTP the way browsers do |
| Non-browser TLS download (v2.3) | ≥ 1 MB over TLS by a client whose JA4 (version + cipher set) isn't the host's browser; medium within 120 s of a scripted HTTP request | A download your browser didn't make has a reason |
| Bare-IP Host | HTTP Host header that's an IP address | Weak, but it adds up |

Signals are **scored per server**, so several independent weak signals outrank one strong one. Output is a ranked Markdown or JSON report with defanged names, ATT&CK IDs and a plain-English "why" for each finding. An allowlist file suppresses reviewed, known-good beaconers. It is read-only, needs only scapy, and processes the fixture in about 0.7 s.

**Result on the synthetic fixture:**

| Rank | Server | Score | Signals |
|---|---|---:|---|
| 1 | 93.152.209[.]36 (dasiiiitt[.]com) | 145 | HTTP-on-443 mismatch · beacon 60.2 s, CV 0.002, 122/123 identical sizes · NetSupport UA · bare-LF framing · bare-IP Host |
| 2 | 96.62.224[.]200 (vericheckusgo[.]com) | 55 | PowerShell UA · bare `Mozilla/5.0` UA · bare-IP Host |
| 3 | 52.96.10[.]20 (outlook.office365[.]com) | 45 | Beacon 300 s (the decoy). **Correctly ranked below both malicious hosts; removed by `--allow office365.com`** |
| 4 | 203.0.113[.]50 (documentation-only address) | 35 | **Jittered** TLS beacon, 45 s ±20%, with missed check-ins, a new connection each time. **No Suricata rule fires on it**; `portproof` is the only layer that sees it |

The irregular-telemetry decoy and (v2.2) an idle TLS session with Windows keep-alives are **not** flagged. The regular Office 365 heartbeat **is** flagged, and that is deliberate and honest: regularity alone can't tell a heartbeat from a RAT. What separates them here is the port/protocol mismatch, the absence of a scripted User-Agent, and the analyst's allowlist. `tests/test_portproof.py` turns these outcomes, plus the Zeek-mode and simulation results below, into regression checks. As of v2.3 that is 27 checks, plus 5 that run on the real capture (32 in total, all passing).

### 6.2 Jitter-tolerant scoring, measured

Real RATs often randomise their check-in interval specifically to defeat regularity tests like v2's first version (CV only). `tests/beacon_sim.py` measures the current scoring on 1,000 simulated two-hour hosts per scenario:

| Timing | Measure | Rate |
|---|---|---:|
| 60 s beacon, ±0% / ±10% / ±20% / ±30% jitter | Detected | 100% each |
| 60 s beacon, ±35% jitter | Detected | 94.9% |
| 60 s beacon, ±40% / ±50% jitter | Detected | 19.6% / 0.1% |
| 60 s ±30%, with 10% of check-ins missed | Detected | 99.8% |
| Poisson (memoryless) timing, mean 60 s | False positive | 0.0% |
| Bursty telemetry mix | False positive | 0.0% |
| Human browsing (lognormal gaps) | False positive | 0.0% |
| Semi-regular random timing (gamma, k = 4) | False positive | 0.0% |

The tolerance was chosen from a sweep. Widening it to ±40% catches ±40% jitter but starts producing false positives on the gamma model (2.3%), so the default is ±30% and `--beat-tol` exposes the trade-off. **These are timing models, not production traffic.** Real-network false-positive rates still have to be measured, and a beacon with more than ±40% jitter evades the check by design.

### 6.3 Zeek-log mode

`portproof` also accepts a directory of Zeek logs (`conn`, `http`, `dns`, `ssl`; TSV or JSON; gzip accepted), so it can run over days of sensor data instead of one capture. Protocol comes from Zeek's own content-based service detection, and beacon events from `http.log` requests and `conn.log` connection starts. Tested on Zeek-schema logs derived from the fixture with tshark (real Zeek wasn't installable in the build environment), it reproduces the PCAP-mode ranking: C2 first, mismatch, metronome, PowerShell UA, the jittered beacon. One documented difference: a beacon riding **one long-lived TLS connection** has a single `conn.log` row, so Zeek mode can't time it. PCAP mode can.

### 6.4 On the real capture — two bugs found and fixed (v2.2)

The fixture passed every test. The real capture broke `portproof` twice on its first run, and both failures came from **assumptions built into the fixture**:

| Bug | What happened on real traffic | Root cause | Fix (regression-tested) |
|---|---|---|---|
| **False positives** | Bing (Akamai, 23.219.89[.]37) and Microsoft Azure Front Door (150.171.110[.]177) flagged as "beacons": every 45 s, 1-byte messages | Windows **TCP keep-alive probes** on idle TLS sessions (a 1-byte segment re-sending the last acknowledged byte). tshark marks all 164 and 129 of them `tcp.analysis.keep_alive` | Segments of ≤1 byte with seq = next−1 are skipped. Fixture gained an idle keep-alive session as a decoy |
| **Missed signal** | The C2's `NetSupport Manager/1.3` User-Agent was never flagged | NetSupport uses **bare-LF HTTP framing**; the parser expected CRLF. The fixture had used CRLF, so it never exposed this | Parser accepts both, and bare-LF framing is now a finding of its own (`nonstandard_http_framing`). Fixture now reproduces the real framing and real body sizes (22/84/250/36 B) |

**Result after the fixes, on the real capture** (231 TCP flows, 139 HTTP requests, 4.9 s):

| Rank | Server | Score | Signals |
|---|---|---:|---|
| 1 | 93.152.209[.]36 (dasiiiitt[.]com) | 145 | HTTP-on-443 mismatch · 60.1 s metronome (CV 0.001, 122/123 requests exactly 232 B) · NetSupport UA · bare-LF framing · bare-IP Host |
| 2 | 96.62.224[.]200 (vericheckusgo[.]com) | 55 | PowerShell UA · bare `Mozilla/5.0` UA · bare-IP Host |
| 3 (v2.3) | 167.82.48[.]223 (www.python.org) | 10 | Non-browser TLS download, 11.1 MB, 2.1 s after the PowerShell request (medium) |

**Nothing else is flagged.** No hits on Windows Update, Bing, telemetry, Google or AD. Real-capture assertions in the test suite (run when `REAL_PCAP` is set) check exactly these three servers, the C2 ranked first, the 60 s / 232 B heartbeat, and JA4 agreement with Wireshark.

### 6.5 TLS client fingerprints (JA4, v2.3)

`portproof` computes JA4 ([FoxIO](https://github.com/FoxIO-LLC/ja4)) for every TLS ClientHello, reassembled across TCP segments. Chrome and Edge hellos with post-quantum key shares span two segments; fingerprinting only the first one failed on 66 of 125 hellos before reassembly was added. **On the real capture, all 122 TCP ClientHellos match Wireshark 4.2's `tls.handshake.ja4` exactly**, and the test suite re-checks this.

The real data also showed how *not* to use JA4. Edge produced 18 different full fingerprints, because the third part changes with each connection's extension set, so "rare full JA4" would flag ordinary browsing. The stable unit is the **version + cipher-set prefix** (`t13d1516h2_8daaf6152771` for Edge here). `portproof` uses that prefix to learn each host's browser family and flags bulk TLS downloads by anything else. JA4 is also attached to every TLS beacon finding.

### 6.6 Limits, stated plainly

`portproof` can't see inside TLS. Real TLS on 443, plus heavy jitter (over ±40%) or traffic shaped to look like browsing, defeats the mismatch and beacon checks. JA4 (6.5) narrows the gap when the implant uses its own TLS stack, but an implant that borrows the system's or the browser's stack looks like them. Host telemetry is the remaining layer (Section 12). It is a triage tool for captures and log batches, not a line-rate sensor.

## 7. MITRE ATT&CK mapping (observed only)

| Technique | ID | Evidence | Status |
|---|---|---|---|
| Drive-by Compromise | T1189 | Ad-domain burst before delivery | INFERENCE |
| User Execution | T1204 | The first lookup of the delivery name (18:21:49.712) belongs to the PowerShell fetch itself, so no browser visited it first; consistent with a user-pasted command (ClickFix) | INFERENCE |
| Command and Scripting Interpreter: PowerShell | T1059.001 | `WindowsPowerShell/5.1` User-Agent on the delivery request | Observed |
| Ingress Tool Transfer | T1105 | HTML page + 6 MB file from 96.62.224[.]200 | Observed |
| Application Layer Protocol: Web Protocols | T1071.001 | C2 over HTTP POSTs, 125 over 2h02m | Observed |
| **Non-Standard Port** (new) | **T1571** | HTTP carried on TCP/443, a port normally used for TLS | Observed |
| Data Encoding (replaces T1027) | T1132 | `CMD=ENCD` fields carry opaque encoded data; whether it is also encrypted (T1573) isn't decidable from the capture | Observed |
| Remote Access Tools | T1219 | NetSupport Manager client ↔ NetSupport Gateway (UA + server banner) | Observed |

v1 used T1027 (Obfuscated Files or Information), which describes files and artifacts on the host, not C2 traffic. T1219 was renamed from "Remote Access Software" to "Remote Access Tools" in ATT&CK v17.

## 8. Real-world relevance — what problem this solves

This capture isn't an exotic one-off. Its chain is fake verification lure → user-run PowerShell → legitimate remote-admin software used as a RAT, and that is one of the most common intrusion patterns of 2025–26:

- **The delivery technique dominates initial access.** Microsoft's Digital Defense Report 2025 attributed 47% of initial-access cases handled by its Defender Experts team to ClickFix, ahead of conventional phishing. Recorded Future assesses it will very likely stay a primary initial-access vector through 2026.
- **NetSupport is a standard ClickFix payload.** Palo Alto Unit 42 documented a 2025 ClickFix campaign delivering NetSupport RAT across healthcare, legal and other sectors. SANS ISC documented the SmartApeSG ClickFix campaign pushing NetSupport in May 2026. eSentire notes that NetSupport C2 gateway URLs **often contain "fakeurl.htm"**, which is the independent source for this report's recommendation to hunt that path across campaigns.
- **Abuse of legitimate remote tools is growing fastest.** The Huntress 2026 Cyber Threat Report measured a 277% rise in RMM abuse in 2025, and its team now sees it in almost 40% of incidents it investigates. These tools are signed and trusted, so file-reputation and allowlisting controls tend to wave them through. **The network behaviour is often the clearest evidence.**

**The problem this project addresses:** small and mid-size organisations (and the MSPs serving them) usually have a firewall that allows outbound 443, no TLS inspection, maybe a Suricata or Zeek sensor, and no budget for a commercial NDR. In that setup this chain goes unseen at three points: outbound 443 is assumed to be TLS, PowerShell fetching from the web isn't inspected, and a trusted remote-admin tool looks legitimate. This project shows each of those gaps on a real capture. It provides free, tested detections for each (Suricata rules 1000010–1000012, Splunk/Zeek queries), plus a PCAP triage tool an analyst can run on any capture without a threat-intel subscription.

## 9. Findings and recommendations

**Findings**

1. **Confirmed NetSupport RAT infection** of DESKTOP-5OMVI3L (10.11.10[.]147, edward.winslow), C2 to 93.152.209[.]36:443 / dasiiiitt[.]com from 18:22:07 UTC for the full 2h02m.
2. **The C2 is plaintext HTTP on 443.** Any "443 = TLS" assumption misses it (T1571).
3. **The beacon is metronomic:** 60.0–60.3 s, one connection, one request repeated 122×.
4. **Delivery was PowerShell** fetching from vericheckusgo[.]com, a pattern consistent with ClickFix (INFERENCE).
5. **The server went silent** after two replies, so detection has to hunt the outbound pattern.
6. **No bulk exfiltration** was observed; NetSupport's risk is interactive control.
7. **The noise is instructive:** WPAD, Windows Update and telemetry are separated by User-Agent, SNI and timing, not by volume. **(v2.3)** The python.org download looked like noise by those same tests. Only its TLS fingerprint showed that the browser didn't make it.
8. **(v2)** The v1 detections had two defects that testing would have caught: the rules didn't load, and Splunk query 2 couldn't fire on a single-connection beacon. *Detections that haven't been executed aren't detections yet.*
9. **(v2.2)** The NetSupport client speaks **non-standard HTTP** (bare-LF line endings, padded headers), a durable signal that is independent of domains, IPs and User-Agents.
10. **(v2.2)** One ad-network connection received **~6 MB behind Encrypted Client Hello** a minute before delivery. Its content is unknown, but it shows that SNI-based visibility is eroding, and that DNS logs must be kept.

**Recommendations: this incident**

- Deploy rules 1000001–1000004 now; run 1000010–1000012 in alert-only mode for a week to measure noise.
- Block 93.152.209[.]36 / dasiiiitt[.]com and 96.62.224[.]200 / vericheckusgo[.]com at proxy and DNS. Hunt history for any host that resolved them or POSTed to `/fakeurl.htm`.
- Isolate and re-image DESKTOP-5OMVI3L; reset edward.winslow's credentials. Two hours of interactive access means process-killing isn't enough cleanup.

**Recommendations: detection engineering**

- Never key a C2 rule on the port. Match the protocol actually on the wire, and alert on mismatches (1000010 / Section 5.4).
- Treat a PowerShell User-Agent on outbound HTTP as high-value; browsers don't send it.
- **Test every rule against traffic before shipping it.** Add `suricata -r` on a known-bad and a known-good PCAP to the deployment pipeline (`tests/` is a working template).
- Inventory approved remote-admin tools. Any NetSupport / RMM traffic to a gateway you don't operate is an incident.

## 10. IOC list (defanged)

| Indicator | Type | Role | Confidence |
|---|---|---|---|
| 93.152.209[.]36 | IPv4 | NetSupport C2 (443, plaintext HTTP) | Confirmed by observation |
| dasiiiitt[.]com | Domain | C2 domain | Confirmed |
| 96.62.224[.]200 | IPv4 | Delivery server | Confirmed |
| vericheckusgo[.]com | Domain | Delivery domain | Confirmed |
| hxxp://93.152.209[.]36/fakeurl.htm | URL | C2 endpoint | Confirmed |
| hxxp://vericheckusgo[.]com/ | URL | Delivery page (script malicious — ATTRIBUTED) | Confirmed |
| hxxp://96.62.224[.]200/5555.mp4 | URL | 6,045,311 B (not malicious alone — ATTRIBUTED) | Confirmed |
| NetSupport Manager/1.3 | User-Agent | RAT client | Confirmed |
| NetSupport Gateway/1.92 (Windows NT) | Server banner | RAT gateway | Confirmed |
| crownherliving[.]com, wuntred[.]com, adsmanagertgo[.]click, manageradsforsites[.]com | Domains | Suspected lure | Timing only — validate before blocking |
| 10.11.10[.]147 / DESKTOP-5OMVI3L / edward.winslow | Internal | Scoping, not blocking | — |

There are no file hashes, because nothing was extracted, and no JA3/JA4, because the C2 has no TLS.

## 11. What I learned

- **A port number is not a protocol.** The C2 ran on 443 with no TLS at all.
- **The boring fields are the evidence:** a User-Agent, a URI, a DNS answer, a DHCP hostname.
- **Regularity is a signal, and absence of a response is evidence.**
- **Separate what you saw from what you inferred**, and say which is which.
- **Reassembly matters:** the username was invisible to a per-packet scan.
- **(v2) A detection you haven't run is a hypothesis.** Both v1 detection defects were invisible on paper and obvious the moment the rules were executed. Reviewing my own report against itself also turned up two internal inconsistencies the answer key couldn't have caught.
- **(v2) Generalise the lesson, not the IOC.** The domain will be different next week; the port mismatch, the metronome and the PowerShell fetch probably won't be.
- **(v2.2) A fixture built from assumptions inherits them.** My synthetic capture used RFC-correct HTTP and had no idle sessions, so it passed a parser that failed on the real thing in two ways. Synthetic tests prove the logic; only real traffic proves the assumptions. Every real-capture surprise is now a fixture decoy, so it can't recur.
- **(v2.3) A new lens can reopen a closed question.** The python.org download had passed every test as background noise. A TLS fingerprint showed it wasn't the browser, so the call changed from background to possibly part of the chain.
- **(v2.2) Re-measure your own numbers, in both directions.** Five of v1's figures were wrong, truncated or incomplete, and none was visible until the same bytes were measured a second way. One of my own v2.2 corrections was also wrong at first: v1's "442 packets" counted only traffic *to* the ad host, and I had called it a 10× error before checking the direction.

## 12. Next steps

1. ~~Run `verify_real_pcap.sh` on the real PCAP~~ **Done in v2.2**: every item closed, and two tool bugs found and fixed.
2. ~~Capture screenshots A–H~~ **Done in v2.3**, in Wireshark 4.2.2 on the real capture (Section 4).
3. ~~Publish as a repository with CI~~ **Done in v2.1:** git repository, GitHub Actions workflow (fixtures → Suricata exact-count check → `portproof` regression checks, 27 as of v2.3 → beacon simulation). Push it to GitHub to make it public.
4. ~~Jitter-tolerant scoring; Zeek-log input~~ **Done in v2.1.** ~~JA4~~ **Done in v2.3.** Still open: measuring false positives on a week of real traffic (for example a home-lab Security Onion sensor).
5. **Correlate with the endpoint:** with Sysmon, the delivery is visible as `powershell.exe` making a network connection (Event ID 3) seconds before an unknown process beacons out. That is the host half of the same story.
6. **Incident report:** the final project in the series, written for a non-technical audience from this analysis.

## References

- Malware-Traffic-Analysis.net, 2026-11-10 exercise and answers — https://malware-traffic-analysis.net/2026/11/10/
- MITRE ATT&CK T1219 Remote Access Tools — https://attack.mitre.org/techniques/T1219/ · v17 release notes — https://attack.mitre.org/resources/updates/updates-april-2025/
- Palo Alto Unit 42, ClickFix campaigns (NetSupport RAT) — https://unit42.paloaltonetworks.com/preventing-clickfix-attack-vector/
- eSentire, NetSupport RAT ClickFix distribution — https://www.esentire.com/security-advisories/netsupport-rat-ClickFix-distribution
- SANS ISC, "Unidentified RAT pushes NetSupport RAT" (2026-06-01) — https://isc.sans.edu/diary/Unidentified+RAT+pushes+NetSupport+RAT/33034/
- Recorded Future Insikt Group, ClickFix campaigns — https://www.recordedfuture.com/research/clickfix-campaigns-targeting-windows-and-macos
- Microsoft Digital Defense Report 2025 (ClickFix 47% of initial access), as reported by Android Headlines — https://www.androidheadlines.com/2025/10/microsoft-warns-rising-clickfix-attacks-are-fooling-users-into-running-malware.html
- Huntress, RMM abuse up 277% — https://www.huntress.com/blog/rmm-abuse-trusted-tools-untrusted-hands
