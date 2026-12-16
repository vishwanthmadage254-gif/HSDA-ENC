# relay_server.py - HSDA untrusted relay ("cloud") for Raspberry Pi 4.
# Holds NO keys. Stores ciphertext, adds / scales it blindly, and (for the demo) can play attacker.
#   python3 relay_server.py            -> dashboard on http://<pi-ip>:5000
import os
import random
import threading
import time
from collections import deque

from flask import Flask, jsonify, request, send_from_directory

P = 65537
HERE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
lock = threading.RLock()

DIM = {1: 6, 2: 8}
state = {}


def fresh():
    state.clear()
    state.update({
        "messages": {}, "index": {}, "mid": 0, "did": 0, "eid": 0,
        "inbox": {}, "nodes": {}, "events": [], "opstats": [], "deliveries": {},
        "observed": {}, "last_op": None,
        "counts": {"uploads": 0, "delivered": 0, "ops": 0, "tampers": 0, "detected": 0, "undetected": 0,
                   "acks_ok": 0, "acks_fail": 0},
        "enc_us": deque(maxlen=40), "dec_us": deque(maxlen=40), "bytes": deque(maxlen=40),
    })


fresh()
bench = {"ready": False}


def log(kind, text, **kw):
    state["eid"] += 1
    ev = {"id": state["eid"], "ts": time.time(), "kind": kind, "text": text}
    ev.update(kw)
    state["events"].append(ev)
    del state["events"][:-250]
    print("[%s] %s" % (kind.upper(), text))


# ---------------------------------------------------------------- math helpers
def rank_and_null(rows, dim):
    """Gaussian elimination mod P. Returns (rank, a nullspace vector n with rows.n = 0 if nullity==1)."""
    M = [r[:] for r in rows]
    piv, r = [], 0
    for c in range(dim):
        p = next((i for i in range(r, len(M)) if M[i][c] % P), None)
        if p is None:
            continue
        M[r], M[p] = M[p], M[r]
        iv = pow(M[r][c], -1, P)
        M[r] = [x * iv % P for x in M[r]]
        for i in range(len(M)):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(x - f * y) % P for x, y in zip(M[i], M[r])]
        piv.append(c)
        r += 1
    if dim - r != 1:
        return r, None
    free = [c for c in range(dim) if c not in piv][0]
    v = [0] * dim
    v[free] = 1
    for i, c in enumerate(piv):
        v[c] = (-M[i][free]) % P
    return r, v


def knowledge():
    out = []
    for (f, t, ver), rows in state["observed"].items():
        dim = DIM[ver]
        rk, _ = rank_and_null(rows, dim)
        out.append({"route": "%s>%s" % (f, t), "ver": ver, "seen": len(rows), "rank": rk, "need": dim - 1})
    return out


# ---------------------------------------------------------------- zero-key audit
def audit():
    files, flagged = [], []
    for root, _dirs, fs in os.walk(HERE):
        for f in fs:
            rel = os.path.relpath(os.path.join(root, f), HERE)
            if "__pycache__" in rel:
                continue
            files.append(rel)
            low = f.lower()
            if low.endswith((".json", ".pem", ".key", ".pfx")) or "key" in low:
                flagged.append(rel)
    return {"dir": HERE, "files": sorted(files), "flagged": sorted(flagged), "count": len(flagged)}


# ---------------------------------------------------------------- messages
def new_msg(f, t, g, ver, n, origin, label="", cnt=1, ln=0, to=None):
    state["mid"] += 1
    m = {"mid": state["mid"], "f": f, "t": t, "g": g, "ver": ver, "n": n, "chunks": [None] * n,
         "origin": origin, "label": label, "state": "held", "cnt": cnt, "ln": ln, "delivered": 0,
         "verdict": {"ok": 0, "fail": 0, "reasons": []}, "created": time.time(), "to": to or t}
    state["messages"][m["mid"]] = m
    return m


def complete(m):
    return all(c is not None for c in m["chunks"])


def deliver(m, i, op, extra=None):
    ch = m["chunks"][i]
    state["did"] += 1
    wire = {"f": m["f"], "t": m["to"], "g": m["g"], "i": i, "n": m["n"], "ver": m["ver"], "op": op,
            "c": ch["c"], "cnt": m["cnt"], "ln": m["ln"], "did": state["did"], "mid": m["mid"]}
    if ch.get("mac"):
        wire.update({"mac": ch["mac"], "boot": ch["boot"], "seq": ch["seq"]})
    state["deliveries"][state["did"]] = {"mid": m["mid"], "i": i}
    state["inbox"].setdefault(m["to"], deque()).append(wire)
    m["delivered"] += 1
    state["counts"]["delivered"] += 1
    if m["delivered"] >= m["n"]:
        m["state"] = "delivered"
    log("deliver", "-> %s : message #%d chunk %d/%d (op=%s)" % (m["to"], m["mid"], i + 1, m["n"], op),
        f=m["f"], t=m["to"])


def valid_pair(a, b):
    if a is None or b is None:
        return "message not found"
    if not (complete(a) and complete(b)):
        return "both messages must be fully uploaded"
    if (a["f"], a["t"], a["ver"]) != (b["f"], b["t"], b["ver"]):
        return "different key/direction/scheme - adding them would decrypt to garbage"
    if a["n"] != b["n"]:
        return "messages have different chunk counts"
    return None


# ---------------------------------------------------------------- routes
@app.get("/")
def home():
    return send_from_directory(HERE, "dashboard.html")


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "role": "relay", "keys": audit()["count"]})


@app.post("/api/upload")
def upload():
    d = request.get_json(force=True, silent=True) or {}
    try:
        f, t, g = str(d["f"]), str(d["t"]), str(d["g"])
        i, n, ver = int(d["i"]), int(d["n"]), int(d["ver"])
        c = [int(x) % P for x in d["c"]]
        assert ver in DIM and len(c) == DIM[ver] and 0 <= i < n <= 200
    except Exception:
        return jsonify({"error": "bad packet"}), 400
    size = len(request.get_data())
    with lock:
        c_ = state["counts"]
        c_["uploads"] += 1
        key = (f, g)
        mid = state["index"].get(key)
        m = state["messages"].get(mid) if mid else None
        if m is None or m["n"] != n:
            m = new_msg(f, t, g, ver, n, "upload", ln=int(d.get("ln", 0)))
            state["index"][key] = m["mid"]
        m["chunks"][i] = {"c": c, "mac": d.get("mac"), "boot": d.get("boot", 0), "seq": d.get("seq", 0)}
        obs = state["observed"].setdefault((f, t, ver), [])
        if c not in obs:
            obs.append(c)
            del obs[:-80]
        if d.get("enc_us") is not None:
            state["enc_us"].append(d["enc_us"])
        state["bytes"].append(size)
        print("[INCOMING CIPHERTEXT] %s->%s v%d chunk %d/%d: %s  (plaintext unknown)" % (f, t, ver, i + 1, n, c))
        log("upload", "%s uploaded ciphertext chunk %d/%d for %s (v%d, %d bytes) - held=%s"
            % (f, i + 1, n, t, ver, size, bool(d.get("hold"))), f=f, t=t)
        if d.get("hold"):
            m["state"] = "held"
        else:
            deliver(m, i, "fwd")
    return jsonify({"ok": True, "mid": m["mid"]})


@app.get("/api/poll")
def poll():
    node = request.args.get("node", "?")
    with lock:
        state["nodes"][node] = {"last": time.time(), "ip": request.remote_addr}
        q = state["inbox"].get(node)
        msg = q.popleft() if q else None
    return jsonify({"msg": msg})


@app.post("/api/ack")
def ack():
    d = request.get_json(force=True, silent=True) or {}
    with lock:
        did = d.get("did")
        info = state["deliveries"].get(did)
        ok = bool(d.get("ok"))
        c_ = state["counts"]
        c_["acks_ok" if ok else "acks_fail"] += 1
        if d.get("dec_us") is not None:
            state["dec_us"].append(d["dec_us"])
        if info:
            m = state["messages"].get(info["mid"])
            if m:
                m["verdict"]["ok" if ok else "fail"] += 1
                if not ok:
                    m["verdict"]["reasons"].append(d.get("reason", "?"))
                if (m["origin"].startswith("tamper") or m["origin"] == "replay") and not m.get("counted"):
                    m["counted"] = True      # one attack = one verdict (the first chunk decides)
                    c_["detected" if not ok else "undetected"] += 1
        log("ack", "%s verdict: %s" % (d.get("node"), "VERIFIED" if ok else "REJECTED (%s)" % d.get("reason")),
            ok=ok, t=d.get("node"))
    return jsonify({"ok": True})


@app.post("/api/op")
def op():
    d = request.get_json(force=True, silent=True) or {}
    kind = d.get("op")
    with lock:
        msgs = state["messages"]
        a = msgs.get(int(d.get("a", 0) or 0))
        b = msgs.get(int(d.get("b", 0) or 0))
        if kind == "add":
            err = valid_pair(a, b)
            if err:
                return jsonify({"error": err}), 400
            t0 = time.perf_counter()
            res = [[(x + y) % P for x, y in zip(ca["c"], cb["c"])] for ca, cb in zip(a["chunks"], b["chunks"])]
            us = (time.perf_counter() - t0) * 1e6
            m = new_msg(a["f"], a["t"], "sum%d" % (state["mid"] + 1), a["ver"], a["n"], "add",
                        "C%d + C%d" % (a["mid"], b["mid"]), a["cnt"] + b["cnt"], max(a["ln"], b["ln"]))
            rows = [("C%d" % a["mid"], a["chunks"][0]["c"]), ("C%d" % b["mid"], b["chunks"][0]["c"])]
            label = "(C%d + C%d) mod 65537" % (a["mid"], b["mid"])
        elif kind == "scale":
            if a is None or not complete(a):
                return jsonify({"error": "pick a fully uploaded message"}), 400
            k = int(d.get("k", 2))
            t0 = time.perf_counter()
            res = [[(k * x) % P for x in ch["c"]] for ch in a["chunks"]]
            us = (time.perf_counter() - t0) * 1e6
            m = new_msg(a["f"], a["t"], "scl%d" % (state["mid"] + 1), a["ver"], a["n"], "scale",
                        "%d x C%d" % (k, a["mid"]), a["cnt"], a["ln"])
            rows = [("C%d" % a["mid"], a["chunks"][0]["c"])]
            label = "(%d * C%d) mod 65537" % (k, a["mid"])
        elif kind in ("release", "replay"):
            if a is None or not complete(a):
                return jsonify({"error": "pick a fully uploaded message"}), 400
            if kind == "release":
                for i in range(a["n"]):
                    deliver(a, i, "fwd")
                return jsonify({"ok": True})
            m = new_msg(a["f"], a["t"], a["g"], a["ver"], a["n"], "replay", "replay of #%d" % a["mid"], a["cnt"], a["ln"])
            m["chunks"] = [dict(ch) for ch in a["chunks"]]
            state["counts"]["tampers"] += 1
            log("attack", "ATTACK replay of message #%d" % a["mid"], f="relay")
            for i in range(m["n"]):
                deliver(m, i, "fwd")
            return jsonify({"ok": True})
        elif kind == "tamper":
            if a is None or not complete(a):
                return jsonify({"error": "pick a fully uploaded message"}), 400
            how = d.get("kind", "naive")
            m = new_msg(a["f"], a["t"], a["g"], a["ver"], a["n"], "tamper:" + how, "%s tamper of #%d" % (how, a["mid"]),
                        a["cnt"], a["ln"])
            m["chunks"] = [dict(ch) for ch in a["chunks"]]
            c0 = m["chunks"][0]["c"] = list(a["chunks"][0]["c"])
            dim = len(c0)
            if how == "naive":
                c0[0] = (c0[0] + 99) % P
                note = "added +99 to ciphertext slot 0"
            elif how == "random":
                j, dl = random.randrange(dim), random.randrange(1, P)
                c0[j] = (c0[j] + dl) % P
                note = "random change in slot %d" % j
            elif how == "forge":
                rows = state["observed"].get((a["f"], a["t"], a["ver"]), [])
                rk, nv = rank_and_null(rows, dim)
                if nv is None:
                    del state["messages"][m["mid"]]
                    return jsonify({"error": "attacker has only learned rank %d of %d - capture more ciphertexts first"
                                    % (rk, dim - 1)}), 400
                delta = [0] * dim
                delta[0] = 99
                if nv[0]:
                    j = next(x for x in range(1, dim) if nv[x])
                    delta[j] = (-99 * nv[0] * pow(nv[j], -1, P)) % P
                c0[:] = [(x + y) % P for x, y in zip(c0, delta)]
                note = "informed forgery: delta orthogonal to the learned hyperplane normal"
            else:
                del state["messages"][m["mid"]]
                return jsonify({"error": "unknown tamper kind"}), 400
            state["counts"]["tampers"] += 1
            log("attack", "ATTACK %s on message #%d: %s" % (how, a["mid"], note), f="relay")
            for i in range(m["n"]):       # chunk 0 is altered, the rest are re-sent unchanged
                deliver(m, i, "fwd")
            return jsonify({"ok": True, "note": note})
        else:
            return jsonify({"error": "unknown op"}), 400

        m["chunks"] = [{"c": c} for c in res]
        state["counts"]["ops"] += 1
        state["opstats"].append({"t": time.time(), "op": kind, "us": us, "chunks": len(res)})
        del state["opstats"][:-60]
        state["last_op"] = {"label": label, "us": us, "rows": [{"l": l, "c": c} for l, c in rows] + [{"l": "RESULT", "c": res[0]}],
                            "kind": kind, "chunks": len(res)}
        print("[PROOF] blind %s on relay: %.2f us, 0 keys used" % (kind, us))
        log("op", "Blind %s executed on %d chunk(s) in %.2f us with ZERO keys -> message #%d" % (kind, len(res), us, m["mid"]))
        for i in range(m["n"]):
            deliver(m, i, "agg")
    return jsonify({"ok": True, "mid": m["mid"], "us": us})


@app.post("/api/reset")
def reset():
    with lock:
        fresh()
        log("sys", "Relay state cleared")
    return jsonify({"ok": True})


def avg(dq):
    return round(sum(dq) / len(dq), 1) if dq else None


@app.get("/api/state")
def get_state():
    with lock:
        msgs = []
        for m in sorted(state["messages"].values(), key=lambda x: -x["mid"])[:40]:
            first = m["chunks"][0] if m["chunks"][0] else None
            msgs.append({"mid": m["mid"], "f": m["f"], "t": m["to"], "ver": m["ver"], "n": m["n"],
                         "have": sum(1 for c in m["chunks"] if c), "state": m["state"], "origin": m["origin"],
                         "label": m["label"], "cnt": m["cnt"], "verdict": m["verdict"], "delivered": m["delivered"],
                         "c0": first["c"] if first else None})
        nodes = {k: {"age": round(time.time() - v["last"], 1), "ip": v["ip"]} for k, v in state["nodes"].items()}
        return jsonify({
            "now": time.time(), "audit": audit(), "messages": msgs, "nodes": nodes,
            "events": state["events"][-80:], "opstats": state["opstats"], "last_op": state["last_op"],
            "counts": state["counts"], "knowledge": knowledge(), "bench": bench,
            "avg": {"enc_us": avg(state["enc_us"]), "dec_us": avg(state["dec_us"]), "bytes": avg(state["bytes"])},
            "queue": {k: len(v) for k, v in state["inbox"].items()},
        })


# ---------------------------------------------------------------- one-off benchmark on this Pi
def run_bench():
    r = random.SystemRandom()
    mod = r.getrandbits(4096) | (1 << 4095) | 1          # stands in for n^2 of a 2048-bit Paillier key
    base, ex = r.getrandbits(4000), r.getrandbits(2048) | (1 << 2047)
    t0 = time.perf_counter()
    pow(base, ex, mod)
    enc_ms = (time.perf_counter() - t0) * 1e3
    a, b = r.getrandbits(4090), r.getrandbits(4090)
    t0 = time.perf_counter()
    for _ in range(300):
        (a * b) % mod
    add_us = (time.perf_counter() - t0) / 300 * 1e6
    x, y = [r.randrange(P) for _ in range(8)], [r.randrange(P) for _ in range(8)]
    t0 = time.perf_counter()
    for _ in range(2000):
        [(p + q) % P for p, q in zip(x, y)]
    hsda_us = (time.perf_counter() - t0) / 2000 * 1e6
    bench.update({"ready": True, "paillier_enc_ms": round(enc_ms, 1), "paillier_add_us": round(add_us, 2),
                  "hsda_add_us": round(hsda_us, 2)})
    print("[BENCH] Paillier-2048 encrypt (modexp) %.1f ms | Paillier add %.2f us | HSDA add %.2f us" % (enc_ms, add_us, hsda_us))


def banner():
    a = audit()
    print("\n" + "=" * 70)
    print("  HSDA RELAY - ZERO-KEY FILESYSTEM AUDIT")
    print("  dir     :", a["dir"])
    print("  files   :", a["files"])
    print("  flagged :", a["count"], a["flagged"], "(0 = no key material on this node)")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    banner()
    threading.Thread(target=run_bench, daemon=True).start()
    app.run(host="0.0.0.0", port=int(os.environ.get("HSDA_PORT", "5000")), debug=False, threaded=True)
