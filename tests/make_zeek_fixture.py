#!/usr/bin/env python3
"""Derive Zeek-schema logs (conn/http/ssl/dns) from the synthetic fixture using tshark.

NOT produced by Zeek: real Zeek was not installable in the build environment. The logs follow Zeek's
documented field names and both of its output formats (conn/http as TSV with #fields headers, ssl/dns
as JSON lines), so they test portproof's Zeek reader end to end. tshark is used instead of portproof's
own parser so the test is not circular. Replace with real Zeek output when available:
    zeek -r tests/synthetic.pcap LogAscii::use_json=F
Usage: python3 -I make_zeek_fixture.py synthetic.pcap out_dir
"""
import json
import os
import subprocess
import sys
from collections import defaultdict

FIELDS = ["frame.time_epoch", "tcp.stream", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.flags.syn",
          "tcp.flags.ack", "tcp.len", "http.request.method", "http.host", "http.request.uri", "http.user_agent",
          "http.content_length", "tls.handshake.type", "tls.handshake.extensions_server_name", "http.response.code"]


def tshark(pcap, display_filter, fields):
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return [dict(zip(fields, ln.split("\t"))) for ln in out.splitlines()]


def tsv(path, path_name, fields, rows):
    with open(path, "w") as fh:
        fh.write("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n")
        fh.write(f"#path\t{path_name}\n#fields\t" + "\t".join(fields) + "\n")
        for r in rows:
            vals = []
            for f in fields:
                v = r.get(f)
                vals.append("-" if v in (None, "") else ",".join(v) if isinstance(v, list) else str(v))
            fh.write("\t".join(vals) + "\n")
        fh.write("#close\tsynthetic\n")


def main(pcap, out):
    os.makedirs(out, exist_ok=True)
    pk = tshark(pcap, "tcp", FIELDS)
    st = defaultdict(lambda: {"pk": []})
    for p in pk:
        st[p["tcp.stream"]]["pk"].append(p)
    conns, https, ssls = [], [], []
    for sid, s in st.items():
        pks = s["pk"]
        syn = next((p for p in pks if p["tcp.flags.syn"] in ("1", "True") and p["tcp.flags.ack"] in ("0", "False")), pks[0])
        orig, resp = (syn["ip.src"], syn["tcp.srcport"]), (syn["ip.dst"], syn["tcp.dstport"])
        uid = f"C{int(sid):06d}"
        t0, t1 = float(pks[0]["frame.time_epoch"]), float(pks[-1]["frame.time_epoch"])
        ob = sum(int(p["tcp.len"] or 0) for p in pks if (p["ip.src"], p["tcp.srcport"]) == orig)
        rb = sum(int(p["tcp.len"] or 0) for p in pks if (p["ip.src"], p["tcp.srcport"]) == resp)
        svc = []
        reqs = [p for p in pks if p["http.request.method"]]
        if reqs:
            svc.append("http")
        hello = next((p for p in pks if p["tls.handshake.type"] == "1"), None)
        if hello:
            svc.append("ssl")
            ssls.append({"ts": float(hello["frame.time_epoch"]), "uid": uid, "id.orig_h": orig[0],
                         "id.orig_p": int(orig[1]), "id.resp_h": resp[0], "id.resp_p": int(resp[1]),
                         "server_name": hello["tls.handshake.extensions_server_name"] or None})
        conns.append({"ts": f"{t0:.6f}", "uid": uid, "id.orig_h": orig[0], "id.orig_p": orig[1], "id.resp_h": resp[0],
                      "id.resp_p": resp[1], "proto": "tcp", "service": svc or None, "duration": f"{t1 - t0:.6f}",
                      "orig_bytes": ob, "resp_bytes": rb})
        for q in reqs:
            https.append({"ts": q["frame.time_epoch"], "uid": uid, "id.orig_h": orig[0], "id.orig_p": orig[1],
                          "id.resp_h": resp[0], "id.resp_p": resp[1], "method": q["http.request.method"],
                          "host": q["http.host"], "uri": q["http.request.uri"], "user_agent": q["http.user_agent"],
                          "request_body_len": q["http.content_length"] or 0})
    tsv(os.path.join(out, "conn.log"), "conn", ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                                                 "proto", "service", "duration", "orig_bytes", "resp_bytes"],
        sorted(conns, key=lambda r: float(r["ts"])))
    tsv(os.path.join(out, "http.log"), "http", ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                                                 "method", "host", "uri", "user_agent", "request_body_len"], https)
    with open(os.path.join(out, "ssl.log"), "w") as fh:
        for r in ssls:
            fh.write(json.dumps(r) + "\n")
    dns = tshark(pcap, "dns.flags.response==1", ["frame.time_epoch", "dns.qry.name", "dns.a"])
    with open(os.path.join(out, "dns.log"), "w") as fh:
        for d in dns:
            fh.write(json.dumps({"ts": float(d["frame.time_epoch"]), "query": d["dns.qry.name"],
                                 "answers": [d["dns.a"]] if d["dns.a"] else []}) + "\n")
    print(f"wrote {len(conns)} conn, {len(https)} http, {len(ssls)} ssl, {len(dns)} dns rows to {out}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
