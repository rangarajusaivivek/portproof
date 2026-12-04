# portproof triage: `2026-11-10-traffic-analysis-exercise.pcap`

30,182 packets, 231 TCP flows, 139 HTTP requests, 2026-11-10 18:19:52.691Z to 2026-11-10 20:24:53.906Z.

## Servers ranked by combined signal

| Score | Server | Names (DNS / SNI / Host) |
|---:|---|---|
| 145 | 93.152.209[.]36 | dasiiiitt[.]com |
| 55 | 96.62.224[.]200 | vericheckusgo[.]com |
| 10 | 167.82.48[.]223 | www.python[.]org |

## Findings

**1. port_protocol_mismatch** (high, T1571): 10.11.10.147 -> 93.152.209[.]36:443 (dasiiiitt[.]com)  
Port 443 implies TLS, but the traffic on it is HTTP. Rules keyed on the port ('443 = TLS') will not inspect this correctly.  
`{"observed": "HTTP", "expected": "TLS", "first_seen": "2026-11-10 18:22:07.509Z", "last_seen": "2026-11-10 20:24:25.096Z"}`

**2. beaconing** (high, T1071): 10.11.10.147 -> 93.152.209[.]36:443 (dasiiiitt[.]com)  
123 client messages, every 60.1s +/- 0.08s (CV 0.001). Humans do not browse like this. 122/123 messages are exactly 232 bytes.  
`{"protocol": "HTTP", "connections": 1, "messages": 123, "beacon_mode": "metronome", "interval_mean_s": 60.14, "interval_median_s": 60.14, "interval_min_s": 60.01, "interval_max_s": 60.64, "jitter_cv": 0.0014, "on_beat_share": 1.0, "repeated_size_bytes": 232, "repeated_size_share": 0.992, "bytes_up": 29248, "bytes_down": 534, "first_seen": "2026-11-10 18:22:07.728Z", "last_seen": "2026-11-10 20:24:25.096Z"}`

**3. scripted_http_client** (high, T1219): 10.11.10.147 -> 93.152.209[.]36:443 (dasiiiitt[.]com)  
User-Agent identifies NetSupport client; a browser never sends this.  
`{"request": "POST http://93.152.209.36/fakeurl.htm", "user_agent": "NetSupport Manager/1.3", "first_seen": "2026-11-10 18:22:07.728Z"}`

**4. nonstandard_http_framing** (medium, T1071.001): 10.11.10.147 -> 93.152.209[.]36:443 (dasiiiitt[.]com)  
HTTP request uses bare LF line endings instead of CRLF. Browsers and standard HTTP libraries never do this; custom or legacy malware clients often do.  
`{"request": "POST http://93.152.209.36/fakeurl.htm", "user_agent": "NetSupport Manager/1.3", "first_seen": "2026-11-10 18:22:07.728Z"}`

**5. bare_ip_http_host** (low, T1105): 10.11.10.147 -> 93.152.209[.]36:443 (dasiiiitt[.]com)  
HTTP Host header is a bare IP address (no domain name).  
`{"request": "POST http://93.152.209.36/fakeurl.htm", "user_agent": "NetSupport Manager/1.3", "first_seen": "2026-11-10 18:22:07.728Z"}`

**6. scripted_http_client** (high, T1059.001): 10.11.10.147 -> 96.62.224[.]200:80 (vericheckusgo[.]com)  
User-Agent identifies PowerShell; a browser never sends this.  
`{"request": "GET /", "user_agent": "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.9711", "first_seen": "2026-11-10 18:21:49.930Z"}`

**7. scripted_http_client** (medium, T1105): 10.11.10.147 -> 96.62.224[.]200:80 (vericheckusgo[.]com)  
User-Agent identifies bare 'Mozilla/5.0' (no browser tokens); a browser never sends this.  
`{"request": "GET /5555.mp4", "user_agent": "Mozilla/5.0", "first_seen": "2026-11-10 18:21:59.047Z"}`

**8. bare_ip_http_host** (low, T1105): 10.11.10.147 -> 96.62.224[.]200:80 (vericheckusgo[.]com)  
HTTP Host header is a bare IP address (no domain name).  
`{"request": "GET /5555.mp4", "user_agent": "Mozilla/5.0", "first_seen": "2026-11-10 18:21:59.047Z"}`

**9. non_browser_tls_download** (medium, T1105): 10.11.10.147 -> 167.82.48[.]223:443 (www.python[.]org)  
11.1 MB downloaded over TLS by a client whose fingerprint (t12d180700_4b22cbed5bed_2dae41c691ec) is not this host's browser (t13d1516h2_8daaf6152771_*), e.g. the Windows TLS stack, a script or an updater. It starts 2.1 s after a scripted HTTP request (User-Agent: Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowe) from the same client.  
`{"ja4": "t12d180700_4b22cbed5bed_2dae41c691ec", "browser_ja4_prefix": "t13d1516h2_8daaf6152771", "bytes_down": 11086343, "near_scripted_request": true, "first_seen": "2026-11-10 18:21:52.069Z"}`
