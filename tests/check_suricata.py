#!/usr/bin/env python3
"""Run the Suricata rules over the synthetic fixture and assert exact alert counts per rule and server.
Catches rules that stop loading (the v1 multi-line bug), stop matching, or start firing on decoys.
Run: python3 -I tests/check_suricata.py"""
import collections
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.join(HERE, "..", "detection", "lucky_turkey.rules")
PCAP = os.path.join(HERE, "synthetic.pcap")

EXPECTED = {  # (sid, server) -> alerts on the fixture; anything else is a failure
    (1000001, "93.152.209.36"): 125,
    (1000002, "10.11.10.10"): 1,
    (1000003, "93.152.209.36"): 2,
    (1000004, "10.11.10.10"): 1,
    (1000010, "93.152.209.36"): 3,
    (1000011, "96.62.224.200"): 1,
    (1000012, "93.152.209.36"): 125,
}

with tempfile.TemporaryDirectory() as out:
    subprocess.run(["suricata", "-r", PCAP, "-S", RULES, "-l", out, "-k", "none"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    log = open(os.path.join(out, "suricata.log")).read()
    loaded_ok = "7 rules successfully loaded, 0 rules failed" in log
    got = collections.Counter()
    with open(os.path.join(out, "eve.json")) as fh:
        for line in fh:
            e = json.loads(line)
            if e.get("event_type") == "alert":
                srv = e["dest_ip"] if e["src_ip"].startswith("10.") else e["src_ip"]
                got[(e["alert"]["signature_id"], srv)] += 1

ok = loaded_ok and dict(got) == EXPECTED
print(("PASS" if loaded_ok else "FAIL") + " all 7 rules load")
for k in sorted(set(EXPECTED) | set(got)):
    print(("PASS" if got.get(k, 0) == EXPECTED.get(k, 0) else "FAIL") + f" sid {k[0]} on {k[1]}: {got.get(k, 0)} (expected {EXPECTED.get(k, 0)})")
sys.exit(0 if ok else 1)
