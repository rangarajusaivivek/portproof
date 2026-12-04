# Screenshots: Wireshark 4.2.2 on the real capture

Taken with the real Wireshark GUI (run headless under Xvfb) on `2026-11-10-traffic-analysis-exercise.pcap`
(SHA-256 `b52bd2a4…b61533`). Cropped but otherwise unedited. Times are UTC.

### B: the C2 check-in, plain HTTP on port 443, flagged by Wireshark itself
Filter `ip.addr == 93.152.209.36 && http.request`. Expert Info: *"Unencrypted HTTP protocol detected over encrypted port"*.
The `User-Agent: NetSupport Manager/1.3`, the bare `\n` line endings, the padded `Content-Length:    22` and the body
`CMD=POLL\nINFO=1\nACK=1\n` are all in the clear.

![B](B-c2-post-plaintext-on-443.png)

### H: one filter isolates the whole C2: 127 of 30,182 packets
Filter `_ws.expert.message contains "Unencrypted HTTP"`: the 125 POSTs and the 2 gateway replies, nothing else.

![H](H-wireshark-expert-unencrypted-http-on-443.png)

### D: the beacon, 60.0–60.3 s apart for two hours
Filter `ip.dst == 93.152.209.36 && http.request`, with a "delta time displayed" column.

![D](D-beacon-60s-spacing.png)

### C: Follow TCP Stream: 125 client packets, 2 server packets
The gateway answers twice, then only acknowledges for two hours.

![C](C-follow-tcp-stream-c2.png)

![C2](C2-c2-stream-server-goes-quiet.png)

### E: the delivery, PowerShell then the mp4
Filter `http.user_agent contains "PowerShell" || http.request.uri contains "5555.mp4"`. PowerShell's own request uses
standard `\r\n` line endings, unlike NetSupport's bare `\n` (B).

![E](E-powershell-delivery.png)

### G: DNS for the delivery and C2 domains
Filter `dns.qry.name in {"dasiiiitt.com", "vericheckusgo.com"}` (Wireshark 4.2 needs the commas).

![G](G-dns-delivery-and-c2.png)

### F: the logged-on user
Filter `kerberos.CNameString contains "edward"`, with a CNameString column.

![F](F-kerberos-user-edward-winslow.png)

### A: protocol hierarchy
Statistics → Protocol Hierarchy. The GUI dissects in two passes, so it shows 4,095 TLS frames where tshark's default
single pass shows 4,321; `tshark -2` gives 4,095 too.

![A](A-protocol-hierarchy.png)
