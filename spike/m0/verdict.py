#!/usr/bin/env python3
"""Turn the raw output of one M0 round into PASS or FAIL lines: verdict.py <profile> <dir>"""
import pathlib
import re
import sys

profile, d = sys.argv[1], pathlib.Path(sys.argv[2])
bad = 0


def sections(name):
    f = d / f"{name}.txt"
    text = f.read_text() if f.exists() else ""
    parts = re.split(r"^### (.*)$", text, flags=re.M)
    return {"": parts[0], **dict(zip(parts[1::2], parts[2::2]))}


def check(num, what, ok, detail=""):
    global bad
    bad += not ok
    print(f"{'PASS' if ok else 'FAIL'}\t{profile}\t{num}\t{what}\t{detail}")


def get(s, start):
    return next((v for k, v in s.items() if k.startswith(start)), "")


def secs(text, word="REPLY"):
    """Seconds until the server's answer arrived, or None if it never did."""
    m = re.search(word + r' after ([\d.]+)s: "you are', text)
    return float(m[1]) if m else None


def held(num, what, text, lo, hi):
    t = secs(text)
    err = re.search(r"err=(.*)|FAILED after.*", text)
    check(num, what, t is not None and lo <= t <= hi, f"answer after {t} s" if t else (err[0] if err else "no output"))


s = sections("hold")
held(1, "outbound: SYN held 20 s, then connects", get(s, "held for 20"), 20, 24)
held(1, "outbound: SYN held 100 s, then connects", get(s, "held for 100"), 100, 106)
check(1, "outbound: app gives up after 3 s", "FAILED after 3.0" in get(s, "app gives up"))
held(1, "outbound: its retry is held, then connects", get(s, "its retry"), 4, 8)
m = re.search(r"new_connections=(\d+).*failures=(\d+)", get(s, "other flows"))
check(1, "outbound: other flows continue", bool(m) and int(m[1]) > 1000 and m[2] == "0", m[0].split(" connect_")[0] if m else "")
check(1, "outbound: never reset while waiting", "connection timed out" in get(s, "never decided"), get(s, "never decided").strip().split("\n")[-1][13:])

s = sections("inbound")
if profile == "ambient":
    # Accepted limit (docs/decisions.md, 13): ztunnel gives up after 10 s and resets the client.
    for k in ("held for 20", "held for 100"):
        m = re.search(r"REPLY after ([\d.]+)s.*reset by peer", get(s, k))
        check("1,4", f"inbound, {k} s: ztunnel's own 10 s limit, not earlier", bool(m) and 9.9 <= float(m[1]) <= 11, m[0][:22] if m else "")
else:
    held("1,4", "inbound: held 20 s, then connects", get(s, "held for 20"), 20, 24)
    held("1,4", "inbound: held 100 s, then connects", get(s, "held for 100"), 98, 125)
held("1,4", "inbound: retry is held, then connects", get(s, "app gives up").split("connecting")[-1], 3, 8)
m = re.search(r"new_connections=(\d+).*failures=(\d+)", get(s, "other inbound"))
check("1,4", "inbound: other flows continue", bool(m) and int(m[1]) > 1000 and m[2] == "0", m[0].split(" connect_")[0] if m else "")

s = sections("marks")
conns = int((re.search(r"new_connections=(\d+)", get(s, "conntrack")) or [0, 0])[1])
seen = [int(x) for x in re.findall(r"userspace_packets=(\d+)", get(s, "packets the agent"))]
fast = [int(x) for x in re.findall(r"fast_\w+ \{\s*packets (\d+)", get(s, "nftables"))]
check(2, "one userspace packet per connection", conns > 0 and len(seen) == 2 and all(conns <= x <= conns + 12 for x in seen), f"connections={conns} userspace={seen}")
check(2, "later packets match the mark in the kernel", len(fast) == 4 and min(fast) > 2 * conns, f"fast path={fast}")
marks = [int(x) for x in re.findall(r"mark=(\d+)", get(s, "conntrack"))]
want = 0x10000111 if profile == "ambient" else 0x10000000
check(2, "conntrack mark is right, mesh bits kept", len(marks) >= 2 and all(x == want for x in marks), str([hex(x) for x in marks]))

s = sections("forge")
body = "".join(v for k, v in s.items() if "port" in k)
check(3, "SO_MARK cannot forge a verdict", body.count("connecting") == 12 and "you are" not in body, f"{body.count('connecting')} attempts")
s = sections("smuggle")
check(3, "AF_PACKET and AF_XDP are blocked by the guard", "nothing" in get(s, "with the egress guard"), f"without the guard {get(s, 'reference').count('udp from')} datagrams escaped")
check(3, "normal traffic passes the guard", get(s, "normal traffic").count("you are") == 2)
s = sections("protos")
check(3, "other protocols are blocked", "nothing" in get(s, "with other"), f"without the rule {get(s, 'reference').count(' IP ')} packets arrived")

s = sections("deny")
for k in ("denied at the source", "denied at the destination"):
    b = get(s, k)
    t = [float(x) for x in re.findall(r"(?:FAILED|REPLY) after ([\d.]+)s", b)]
    check(2, f"{k} fails at once", len(t) == 3 and max(t) < 0.5 and "you are" not in b and "timeout" not in b, f"seconds={t}")

s = sections("stale")
check(1, "stale SYN never reaches the application", "saw nothing" in get(s, "server application"))
s = sections("sidecar")
check(1, "NET_ADMIN alone detects that the app gave up", "gave_up_dropped" in get(s, "agent"))
held(1, "NET_ADMIN alone holds and releases", get(s, "retry"), 2, 6)
s = sections("udp")
held(1, "UDP datagram held, then delivered", get(s, "client"), 2, 5)
check(1, "UDP: detects that the app gave up", "gave_up_dropped" in get(s, "agent"))
check(4, "DNS replies reach the DNS queue", "dns_reply" in get(sections("dns"), "agent"))

s = sections("cni")
check(5, "without the plugin the first packet escapes", "10 CONNECTED" in get(s, "without the plugin"))
check(5, "with the plugin the first packet is caught", "10 FAILED connection refused" in get(s, "with the plugin"))
s = sections("perf")
drops = [x.split() for x in get(s, "queue drops").strip().split("\n") if x.strip()]
check(6, "no queue drops or failures under load", len(drops) == 9 and all(x[5] == x[6] == "0" for x in drops) and "failures=0" in get(s, "agent on both"))
check("all", "nothing changed on the host outside the pods", (d / "host-diff.txt").exists() and not (d / "host-diff.txt").read_text().strip(), (d / "host-diff.txt").read_text().strip()[:200] if (d / "host-diff.txt").exists() else "missing")
sys.exit(bad > 0)
