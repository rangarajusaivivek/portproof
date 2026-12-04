# Incident Report — NetSupport RAT Infection (Lucky Turkey)

3 December 2026 · Rangaraju Sai Vivek

> **Basis of this report:** a recorded network capture from a public training exercise (malware-traffic-analysis.net, 10 November 2026). The organization, host and user are the exercise's. Every finding comes from that capture. Every response action is a recommendation; none has been carried out.

## Executive summary

**On 10 November 2026 at 18:22 UTC, a staff workstation was taken over with a remote-control tool and stayed under outside control for at least two hours.** The workstation is DESKTOP-5OMVI3L, used by edward.winslow. The tool is NetSupport Manager, legitimate IT remote-support software that criminals widely misuse. Severity: **High**.

The infection began about a minute after the user's browser loaded several advertising sites. A PowerShell command, not the web browser, then downloaded a page from vericheckusgo[.]com, and the remote-control tool contacted its operator about 18 seconds later. It then checked in every 60 seconds until the recording ended.

What the network evidence shows, and what it can't:

- **Confirmed:** the infected machine, the user, the attacker's servers, and two hours of active check-ins.
- **Not observed:** bulk data leaving the network. The tool sent 29 KB of HTTP requests to its server in two hours (36 KB counting network headers): the size of check-ins, not stolen files.
- **Unknown:** what the attacker did on the machine itself. This tool gives full screen, keyboard and file access, and none of that is visible in network traffic. The machine must be treated as fully compromised.

Three decisions are needed now:

1. **Isolate and rebuild the workstation, and reset edward.winslow's password.** Removing the program is not enough after two hours of remote access.
2. **Block the attacker's servers and search for other infected machines** using the indicators in Appendix A.
3. **Approve two control changes:** stop unapproved remote-access tools, and stop PowerShell from downloading from the internet on staff machines (see Lessons learned and recommendations).

## Incident overview

The incident is a confirmed remote-access-tool compromise of one domain-joined Windows workstation, with no sign of spread in the data available.

| Field | Value |
| --- | --- |
| Incident ID | IR-2026-1110-01 (exercise reference) |
| Classification | Malware: remote access tool used for command and control (MITRE ATT&CK T1219) |
| Severity | **High**: confirmed interactive remote control of a domain workstation and its user session. Not Critical, because no spread, data theft or disruption was observed. Re-rate if host review finds any |
| Status | Analysis complete. Containment, eradication and recovery **recommended, not yet performed** |
| Affected host | DESKTOP-5OMVI3L · 10.11.10[.]147 · MAC 00:12:f0:e5:17:43 |
| Affected user | edward.winslow (domain THELUCKYTURKEY) |
| Environment | LAN 10.11.10[.]0/24 · domain theluckyturkey[.]com · domain controller 10.11.10[.]10 |
| Malware | NetSupport Manager client (`NetSupport Manager/1.3`) talking to a NetSupport Gateway (`1.92`) |
| Attacker servers | Delivery: vericheckusgo[.]com / 96.62.224[.]200 · Control: dasiiiitt[.]com / 93.152.209[.]36, port 443 |
| First malicious activity | 2026-11-10 18:21:49 UTC (PowerShell download) |
| Control channel active | 18:22:07 to at least 20:24:25 UTC, 2 h 02 min, when the recording ends |
| How detected | Exercise alert for NetSupport RAT traffic to 93.152.209[.]36:443; confirmed by packet analysis and by 7 Suricata rules re-run on the capture |
| Evidence | One network capture, 30,182 packets, 18:19:52 to 20:24:53 UTC, SHA-256 `b52bd2a4…b61533` (Appendix B) |

## Timeline

From the first malicious step to the attacker's control channel took 18 seconds; from the ad-site visits to that step, about 66 seconds. All times are UTC on 10 November 2026 and come from the capture's packet timestamps. Rows run in attack order, because each step explains the next.

| Time (UTC) | Event | Basis |
| --- | --- | --- |
| 18:19:52 | Workstation joins the network (DHCP): DESKTOP-5OMVI3L gets 10.11.10[.]147 | Observed |
| 18:19:56 | Machine signs in to the domain (Kerberos, machine account) | Observed |
| 18:20:14 | User edward.winslow signs in | Observed |
| 18:20:43–44 | Browser contacts four advertising domains within 1.5 s | Observed; their role as the lure is inferred |
| 18:20:45–55 | About 6 MB arrive from one ad domain (manageradsforsites[.]com) over encrypted TLS that also hides the site name | Observed; content unknown, not attributed |
| **18:21:49** | **PowerShell downloads a 16 KB page from vericheckusgo[.]com: first malicious step** | Observed |
| 18:21:52 | 11 MB downloaded from www.python.org by a non-browser Windows client (TLS fingerprint), 2.1 s after the PowerShell step | Observed; possibly part of the chain (inferred) |
| 18:21:59 | A 6 MB file, `5555.mp4`, is downloaded from the same server | Observed; per the published answers, the HTML page's script is the malicious part, not this file |
| 18:22:05 | Workstation looks up dasiiiitt[.]com; the answer arrives 1.6 s later | Observed |
| **18:22:07** | **Control channel opens to 93.152.209[.]36 on port 443, 12 ms after the DNS answer; first check-in** | Observed |
| 18:22:07–08 | Attacker's gateway replies twice, then only acknowledges for two hours | Observed |
| 18:23 – 20:24 | One check-in every 60.0–60.3 s on the same connection, 125 in total | Observed |
| 20:24:53 | Recording ends with the channel still open | Observed |

**Investigation:** the capture was analysed on 3 December 2026. All five published exercise answers matched. A second review the same day re-measured every figure on the original capture and corrected five figures in the first analysis. None of them changes the conclusions (Appendix B).

## Detection and analysis

Every step from the PowerShell download onward is proven by packets in the capture; only the ad-site lure is inferred, from timing.

```mermaid
flowchart LR
    A["Ad sites load<br/>4 domains in 1.5 s<br/>18:20:43 · lure inferred"] -- "+66 s" --> B["PowerShell fetch<br/>vericheckusgo[.]com<br/>16 KB page · 18:21:49"]
    B -- "+16 s" --> C["Remote tool starts<br/>looks up dasiiiitt[.]com<br/>18:22:05"]
    C -- "+1.6 s" --> D["Attacker in control<br/>plain HTTP on port 443<br/>check-in every 60 s, 2 h+"]
    style A stroke-dasharray: 5 4
    style D stroke-width:2px
```

*Dashed: inferred from timing. Solid: observed in the capture.*

The evidence for each step:

1. **The lure (inferred).** Four advertising domains were contacted within 1.5 s, 66 s before the first malicious step. Their content was encrypted, so their role can't be proven. The pattern fits "ClickFix": a fake verification page tells the user to paste a command into Windows. That fit is consistent with the evidence, not shown by it.
2. **PowerShell download (proven).** The request for vericheckusgo[.]com carried the User-Agent `WindowsPowerShell/5.1.26100.9711`. Web browsers never identify as PowerShell, so a script or typed command made this request. Nine seconds later the same server sent `5555.mp4` (6,045,311 bytes). In between, at 18:21:52, a non-browser Windows client downloaded 11 MB from www.python.org. Its TLS fingerprint is the Windows system TLS stack, not the Edge browser. A documented ClickFix variant installs Python from python.org this way, so this download is possibly part of the chain. The capture can't show which process made it.
3. **Remote tool starts (proven).** 16 s after the download, the machine looked up dasiiiitt[.]com and connected to it 12 ms after the answer arrived: an automated client, not a person.
4. **Control channel (proven).** The tool talked to 93.152.209[.]36 over **plain, unencrypted HTTP on port 443**, the port normally used for encrypted web traffic. All 125 requests identify as `NetSupport Manager/1.3`; the server identifies as `NetSupport Gateway/1.92`. After the first second, 122 identical 36-byte check-ins arrive every 60.0–60.3 s.

**Why it could be missed.** Three features of this traffic defeat common assumptions:

- **Port 443 was not encrypted.** Tools that treat port 443 as encrypted and skip inspecting it never see the plain-text commands.
- **The server stayed silent.** After two replies it only acknowledged traffic for two hours, so a detection that waits for suspicious *responses* sees almost nothing.
- **The software is legitimate.** NetSupport Manager is commercial IT software, so file-reputation checks tend to allow it.

**How it is caught.** On the original capture, seven Suricata rules fired only on the attacker's traffic. Three of them catch the behaviour rather than this campaign's addresses: plain HTTP on port 443, PowerShell downloading from the web, and NetSupport's command format. The earliest alert, for the delivery domain's DNS lookup, fires 18 s before the control channel opens. A separate triage tool flags exactly the two attacker servers among all 231 connections, with no false alarms (Appendix B).

**Cross-check.** All five published exercise answers match: start time, IP, host name, MAC address and user account. One finding, that the HTML page's script is the malicious component, is taken from the published answers and was not independently verified.

## Scope and impact

One workstation and one user account are confirmed compromised. Nothing in the evidence shows spread, internal reconnaissance or data theft. The evidence is one machine's network traffic, though, so the host itself must still be examined.

| Question | Finding | Basis |
| --- | --- | --- |
| Which machines are affected? | DESKTOP-5OMVI3L only | The capture holds two internal machines: this workstation and the domain controller |
| Did the attacker move to other machines? | No sign of it | The workstation contacted no internal machine except the domain controller |
| Did it probe the domain after infection? | No sign of it | 17 LDAP search requests in the 2 h 02 min after the control channel opened, against 22 in the 2 min 15 s before it (boot and logon): no burst. Domain-mapping tools typically issue hundreds to thousands |
| Was domain credential data pulled (DCSync)? | No | Zero directory-replication requests (`DsGetNCChanges`, the operation DCSync uses). The directory-service calls that did occur are routine: name lookups (`DsCrackNames`: 10 before infection, 16 after) with their bind/unbind calls, plus the machine registering its own service names at boot (2 calls, before infection only) |
| Was data stolen over the network? | Not in bulk | 29,248 bytes of HTTP requests to the C2 in two hours (36,172 bytes counting Ethernet/IP/TCP headers). Five destinations received more upload: Microsoft telemetry, Google, Windows Update, python.org (mostly acknowledgements for its 11 MB download) and Edge |
| What could the attacker do? | Anything the user could, on that machine | NetSupport gives live screen, keyboard, file transfer and command execution |
| Was anything else installed? | **Possibly Python** | 11 MB from python.org by a non-browser client between the two delivery downloads; check the host for a Python runtime under the user profile |
| What did the attacker actually do on the machine? | **Unknown** | Activity inside the encoded check-ins and on the host isn't visible in network data |

**Basis:** every number in this table is reproduced by step 8 of `verify_real_pcap.sh`, and its output is kept in [`evidence/real_capture/scope_checks.txt`](../evidence/real_capture/scope_checks.txt). "Before" and "after" split at the first packet of the control channel (18:22:07.509 UTC).

**Business impact:** no service disruption was observed. The exposure is edward.winslow's session, his saved credentials and any files the machine could reach during the two hours. Whether the attacker used that access can only be settled on the host: from its disk, memory and security logs.

**Limits of this evidence.** The capture covers one 2 h 05 min window on one network segment. It ends with the attacker still connected, so activity after 20:24:53 UTC is unknown. No host logs, disk image or memory image were available.

## Root cause and contributing factors

**Root cause: a PowerShell command was run on the workstation and downloaded the attacker's script from the internet.** What triggered that command isn't visible in the network data. The most likely trigger is a deceptive web page that told the user to paste and run it (a "ClickFix" lure), delivered through the advertising sites loaded a minute earlier. That is an inference; confirming it needs the workstation's PowerShell and Run-dialog history.

Contributing factors:

1. **PowerShell could reach the internet.** Nothing stopped a script engine on a staff workstation from downloading from an unknown site.
2. **Unapproved remote-access software could run and connect out.** The organization doesn't appear to use NetSupport (nothing else in the capture suggests it), yet the client installed and reached an outside gateway.
3. **Outbound port 443 was trusted without inspection.** The attacker's commands crossed the network in plain text for two hours.
4. **Ad content reached the browser unfiltered.** Four ad domains loaded within 1.5 s; one delivered ~6 MB whose content can't be checked, because Encrypted Client Hello hides even the site name.

This pattern is common, not exotic. Microsoft's Digital Defense Report 2025 attributed 47% of the initial-access cases its Defender Experts team handled to ClickFix, and Huntress measured a 277% rise in remote-management-tool abuse in 2025 (sources in Appendix B).

## Response: containment, eradication and recovery

Nine actions, in order; the first five are needed within hours. None has been carried out: this report comes from a recorded exercise, so every status starts at Recommended.

| # | Phase | Action | When | Who | Status |
| --- | --- | --- | --- | --- | --- |
| 1 | Contain | Isolate DESKTOP-5OMVI3L from the network (EDR isolation or switch port). Leave it powered on so memory survives | Immediately | SOC | Recommended |
| 2 | Contain | Capture memory, then a disk image, before any cleanup | Immediately, after 1 | SOC / forensics | Recommended |
| 3 | Contain | Block dasiiiitt[.]com and vericheckusgo[.]com at DNS; 93.152.209[.]36 and 96.62.224[.]200 at firewall and proxy | Immediately | Network team | Recommended |
| 4 | Contain | End edward.winslow's sessions, reset his password, revoke sign-in tokens; review the account's recent sign-ins | Within 1 hour | Identity team | Recommended |
| 5 | Contain | Hunt the estate for 90 days back: lookups of either domain, requests to `/fakeurl.htm`, the `NetSupport Manager` User-Agent, any plain HTTP on port 443 | Within 4 hours | SOC | Recommended |
| 6 | Eradicate | Examine the disk image: PowerShell history and script-block logs (event 4104), the Run-dialog history, the NetSupport files (typically `client32.exe` with `client32.ini`), any Python runtime installed under the user profile around 18:21:52 UTC, and autostart entries such as Run keys, the startup folder and scheduled tasks | Within 24 hours | Forensics | Recommended |
| 7 | Eradicate | Rebuild the workstation from a known-good image; don't clean it in place | After 6 | IT | Recommended |
| 8 | Recover | Return the rebuilt machine to the user and watch it for 7 days with the detections in Appendix B | After 7 | SOC | Recommended |
| 9 | Recover | Re-rate severity and decide on notification if action 6 finds data access, other credentials used, or other hosts | After 6 | IR lead | Recommended |

Actions 1 and 2 are ordered on purpose: isolating first stops the attacker, and keeping power on preserves the memory that action 6 depends on.

## Lessons learned and recommendations

The attack worked because four defaults were trusted: script engines can reach the internet, any remote-access tool can run, port 443 is assumed safe, and ad content is unfiltered. The recommendations close those gaps first.

| # | Recommendation | Closes | Priority | Who |
| --- | --- | --- | --- | --- |
| R1 | Stop PowerShell and other script hosts on staff machines from downloading from the internet (proxy or EDR rule). Turn on PowerShell script-block logging (event 4104) | Factor 1 | High, 30 days | Endpoint team |
| R2 | Allow only the organization's approved remote-access tool; block NetSupport and other unapproved ones with application control | Factor 2 | High, 30 days | Endpoint team |
| R3 | Deploy the tested Suricata rules (Appendix B). Run the three behavioural rules alert-only for one week to measure noise | Factor 3 | High, 2 weeks | SOC |
| R4 | Collect process-to-network telemetry on workstations (Sysmon event 3 or EDR), so the next investigation can see which program started the download | Evidence gap | High, 30 days | Endpoint team / SOC |
| R5 | Hunt weekly for regular check-in patterns with the beacon query or `portproof`, with an allowlist for known updaters | Factor 3 | Medium, 60 days | SOC |
| R6 | Keep DNS query logs for at least 90 days. Encrypted Client Hello hides site names in TLS, so DNS is often the only record of where a machine went | Factor 4 | Medium, 30 days | Network team |
| R7 | Filter ad and newly registered domains at the DNS resolver or browser | Factor 4 | Medium, 60 days | Network team |
| R8 | Brief staff on one rule: no real website asks you to paste a command into Windows | Root cause | Medium, 30 days | Security awareness |

**What worked in the investigation.** Behavioural signals identified the infection without any threat-intelligence feed: a PowerShell User-Agent, plain HTTP on port 443 and a 60-second metronome. All five published answers matched, and re-measuring the evidence on the original capture caught five errors in the first analysis before they reached this report.

**What didn't.** The first detection rules had never been run, and as written they would not have loaded. One hunting query could never have fired on a single long connection. Both were found only by executing them against real traffic, so detections now ship with tests (Appendix B).

**The gap that matters most.** Network evidence proves the infection but can't show its trigger or what the attacker did on the machine. R4 closes that gap for the next incident.

## Appendix A: indicators of compromise

Block the first seven; use the rest to hunt and scope. All are defanged (`[.]`, `hxxp`).

| Indicator | Type | Role | Confidence | Use |
| --- | --- | --- | --- | --- |
| 93.152.209[.]36 | IPv4 | NetSupport control server, plain HTTP on port 443 | Confirmed | Block, hunt |
| dasiiiitt[.]com | Domain | Control server name | Confirmed | Block, hunt |
| hxxp://93.152.209[.]36/fakeurl.htm | URL | Check-in endpoint (POST) | Confirmed | Block, hunt |
| 96.62.224[.]200 | IPv4 | Delivery server | Confirmed | Block, hunt |
| vericheckusgo[.]com | Domain | Delivery server name | Confirmed | Block, hunt |
| hxxp://vericheckusgo[.]com/ | URL | 16 KB page whose script is malicious (per the published answers) | Confirmed delivery | Block, hunt |
| hxxp://96.62.224[.]200/5555.mp4 | URL | 6,045,311-byte file; not malicious on its own (per the published answers) | Confirmed delivery | Block, hunt |
| `NetSupport Manager/1.3` | HTTP User-Agent | Remote tool client, all 125 check-ins | Confirmed | Hunt |
| `NetSupport Gateway/1.92 (Windows NT)` | HTTP Server header | Remote tool gateway | Confirmed | Hunt |
| `WindowsPowerShell/5.1.26100.9711` in a User-Agent | HTTP User-Agent | The delivery download | Confirmed | Hunt (any PowerShell User-Agent to the internet) |
| crownherliving[.]com · wuntred[.]com · adsmanagertgo[.]click · manageradsforsites[.]com | Domains | Ad domains loaded just before delivery | Timing only | Validate before blocking |
| DESKTOP-5OMVI3L · 10.11.10[.]147 · 00:12:f0:e5:17:43 · edward.winslow | Internal host, user | The victim | Scoping only | Scoping only |

No file hashes are listed, because no file was extracted. No TLS fingerprint applies, because the control channel didn't use TLS.

## Appendix B: evidence, detections and method

**Evidence.** Every finding traces to one file, checked by hash before analysis:

| Item | Detail |
| --- | --- |
| Network capture | `2026-11-10-traffic-analysis-exercise.pcap`, 31,077,208 bytes, 30,182 packets, 18:19:52–20:24:53 UTC. SHA-256 `b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533` |
| Source archive | `2026-11-10-traffic-analysis-exercise.pcap.zip`, SHA-256 `315c1d40f49578d48063c73dcec5746604d5d7b5c9082661e4bd0df5db5fbfa5`, from the exercise page |
| Technical analysis | [pcap-analysis.md](pcap-analysis.md) / [pcap-analysis.pdf](pcap-analysis.pdf): the full packet-level analysis behind this report |
| Scope checks | [`evidence/real_capture/scope_checks.txt`](../evidence/real_capture/scope_checks.txt): upload sizes, largest uploads, internal hosts, LDAP and directory-service calls before/after infection |
| Detections and tests | This repository: Suricata rules, the `portproof` triage tool, a re-verification script, and the real-capture output under [`evidence/real_capture/`](../evidence/real_capture/) |

**Method.** The capture was analysed with Wireshark's command-line tool (tshark 4.2.2) and Python (scapy 2.8.0), then cross-checked against the exercise's published answers. A second pass re-measured every figure on the original capture. Nothing was extracted, run or detonated, and no attacker server was contacted.

**Detections, tested on this capture.** All seven Suricata 7 rules fired only on attacker traffic and on none of the ~30,000 legitimate packets:

| Rule | Detects | Alerts |
| --- | --- | --- |
| 1000001 | NetSupport check-in: POST to `/fakeurl.htm` with the NetSupport User-Agent | 125 |
| 1000002 | DNS lookup of the control domain | 1 |
| 1000003 | NetSupport Gateway server header | 2 |
| 1000004 | DNS lookup of the delivery domain (earliest alert, 18:21:49) | 1 |
| 1000010 | Any plain HTTP on port 443 (behavioural) | 3, rate-limited |
| 1000011 | PowerShell User-Agent to the internet (behavioural) | 1 |
| 1000012 | NetSupport command format in the request body (behavioural) | 125 |

**MITRE ATT&CK techniques observed.** T1059.001 PowerShell · T1105 Ingress Tool Transfer · T1071.001 Web Protocols · T1571 Non-Standard Port · T1132 Data Encoding · T1219 Remote Access Tools. Inferred, not proven: T1189 Drive-by Compromise and T1204 User Execution.

**Corrections made before this report.** Re-measuring the original capture corrected the first analysis on five points:

- The check-in body is 36 bytes, not 252.
- The capture holds 139 HTTP requests, not 15.
- One ad host also sent about 6 MB back; the first analysis counted only the 442 packets sent to it.
- The PowerShell build number ends `.9711`, not `.971`.
- The 1.6 s DNS delay was the resolver's; the connection itself followed the answer by 12 ms.

None changes the verdict. A later check added TLS client fingerprints (JA4, matching Wireshark on all 122 TCP ClientHellos). It reclassified the python.org download from background activity to possibly part of the chain.

**Sources**

- [Malware-Traffic-Analysis.net, 2026-11-10 exercise and answers](https://malware-traffic-analysis.net/2026/11/10/index.html): the capture and the published answers.
- [NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): the incident-response framework this report follows.
- [MITRE ATT&CK T1219, Remote Access Tools](https://attack.mitre.org/techniques/T1219/).
- [eSentire, NetSupport RAT ClickFix distribution](https://www.esentire.com/security-advisories/netsupport-rat-ClickFix-distribution): ClickFix PowerShell installs `client32.exe` and `client32.ini`, and NetSupport control URLs often contain `fakeurl.htm`.
- [Huntress, RMM abuse is up 277%](https://www.huntress.com/blog/rmm-abuse-trusted-tools-untrusted-hands): rise in remote-access-tool abuse in 2025.
- [SC Media on Microsoft's TerminalFix report](https://www.scworld.com/news/microsoft-identifies-terminalfix-campaign-spreading-python-reverse-tunnel): a ClickFix variant that installs a legitimate, signed Python runtime directly from python.org.
- [Android Headlines on Microsoft's Digital Defense Report 2025](https://www.androidheadlines.com/2025/10/microsoft-warns-rising-clickfix-attacks-are-fooling-users-into-running-malware.html): ClickFix at 47% of Defender Experts' initial-access incidents.
