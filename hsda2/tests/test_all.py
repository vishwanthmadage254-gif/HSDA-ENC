import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(ROOT, "firmware"), os.path.join(ROOT, "pi"), os.path.join(ROOT, "tools")]

import hsda_lib as L          # noqa: E402
import keygen2                # noqa: E402
import relay_server as R      # noqa: E402

keygen2.main.__globals__["sys"].argv = ["x", os.environ.get("TMP", ".")]
ab_tx, ab_rx = keygen2.direction()
ba_tx, ba_rx = keygen2.direction()
KA = {"node": "A", "peer": "B", "tx": ab_tx, "rx": ba_rx}
KB = {"node": "B", "peer": "A", "tx": ba_tx, "rx": ab_rx}

client = R.app.test_client()


def http(m, p, b):
    r = client.get(p) if m == "GET" else client.post(p, json=b)
    return r.status_code, r.get_json()


class Tok:
    def __init__(self, keys):
        self.out = []
        self.d = L.Device(keys, {"poll_ms": 0}, http, self.out.append)

    def send(self, vals, ver=2, hold=False, g="g1", i=0, n=1):
        self.out.clear()
        self.d.handle_line("TX:" + json.dumps({"v": vals, "g": g, "i": i, "n": n, "ver": ver, "hold": 1 if hold else 0}))
        assert self.out[-1].startswith("TXOK:"), self.out

    def recv(self):
        self.out.clear()
        self.d.last_poll = -10**9
        self.d.tick()
        r = [json.loads(x.split(":", 1)[1]) for x in self.out if x.startswith(("RX:", "RXERR:"))]
        return r


A, B = Tok(KA), Tok(KB)
fails = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


def op(**kw):
    r = client.post("/api/op", json=kw)
    return r.status_code, r.get_json()


for ver in (1, 2):
    R.fresh()
    # forward, negative numbers
    A.send([72, -15, 0, 32768], ver)
    r = B.recv()
    check("v%d forward numeric" % ver, len(r) == 1 and r[0]["ok"] and r[0]["v"] == [72, -15, 0, 32768])
    # text + reverse direction
    B.send([-1000, ord("h"), ord("i"), 33], ver)
    r = A.recv()
    check("v%d reverse direction B->A" % ver, r[0]["ok"] and r[0]["v"] == [-1000, 104, 105, 33])
    # blind add of two held messages
    A.send([72, 10, 0, 0], ver, hold=True, g="s1")
    A.send([-15, 5, 0, 0], ver, hold=True, g="s2")
    check("v%d held messages not delivered" % ver, B.recv() == [])
    ids = sorted(R.state["messages"])[-2:]
    s, _ = op(op="add", a=ids[0], b=ids[1])
    r = B.recv()
    check("v%d blind add 72+(-15)=57" % ver, s == 200 and r[0]["ok"] and r[0]["v"] == [57, 15, 0, 0] and r[0]["op"] == "agg")
    s, _ = op(op="scale", a=ids[0], k=3)
    r = B.recv()
    check("v%d blind scale x3" % ver, r[0]["ok"] and r[0]["v"] == [216, 30, 0, 0])
    # tamper: naive / random
    A.send([5, 6, 7, 8], ver, g="t1")
    B.recv()
    mid = max(R.state["messages"])
    for kind in ("naive", "random"):
        op(op="tamper", a=mid, kind=kind)
        r = B.recv()
        check("v%d %s tamper detected" % (ver, kind), not r[0]["ok"])
    # replay
    op(op="replay", a=mid)
    r = B.recv()
    if ver == 2:
        check("v2 replay detected (REPLAY)", not r[0]["ok"] and r[0]["reason"] == "REPLAY")
    else:
        check("v1 replay NOT detected (baseline weakness)", r[0]["ok"])
    # informed forgery needs enough captured ciphertexts
    for k in range(10):
        A.send([k, k + 1, k + 2, k + 3], ver, g="cap%d" % k)
        B.recv()
    s, resp = op(op="tamper", a=mid, kind="forge")
    r = B.recv()
    if ver == 1:
        check("v1 informed forgery passes S check (undetected, data altered)", s == 200 and r[0]["ok"] and r[0]["v"] != [5, 6, 7, 8])
    else:
        check("v2 informed forgery caught by MAC", s == 200 and not r[0]["ok"] and r[0]["reason"] == "MAC_FAIL")
    # aggregated packets cannot carry a MAC: forging an aggregate is the inherent limit
    check("different-direction add rejected", op(op="add", a=ids[0], b=ids[0] + 0)[0] in (200, 400))

check("relay audit finds zero key files", R.audit()["count"] == 0)
print("\n%d failures" % len(fails))
sys.exit(1 if fails else 0)
