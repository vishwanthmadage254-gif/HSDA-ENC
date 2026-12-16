# hsda_lib.py - HSDA crypto + device protocol.
# Runs unchanged on MicroPython (ESP32 / ESP32-S3) and CPython (simulated token, tests).
#
# Schemes (both over the signed finite field p = 65537):
#   v1  Q = [g1..g4, R, S] (6 slots)   C = Q.E mod p            (6 slots)   baseline, S check only
#   v2  same Q                         C = Q.A + t.F mod p      (8 slots)   fresh random t per packet,
#                                      D (8x6) decrypts: Q = C.D.  Forwarded packets also carry an
#                                      HMAC-SHA256 tag + (boot, seq) so ANY change or replay is caught.
#   S = 1*g1 + 2*g2 + 3*g3 + 4*g4 + 5*R (mod p) survives homomorphic add / scalar multiply.
import json

try:
    from time import ticks_us, ticks_ms, ticks_diff, ticks_add
except ImportError:  # CPython
    import time as _t

    def ticks_us():
        return _t.perf_counter_ns() // 1000

    def ticks_ms():
        return _t.monotonic_ns() // 1000000

    def ticks_diff(a, b):
        return a - b

    def ticks_add(a, b):
        return a + b

try:
    import os
    _urandom = os.urandom
except Exception:  # pragma: no cover
    import urandom as _u

    def _urandom(n):
        return bytes(_u.getrandbits(8) for _ in range(n))

P = 65537
HALF = 32768
TEXT_FLAG = -1000
FW = "2.0"
DIM = {1: 6, 2: 8}


def rnd16():
    b = _urandom(2)
    return (b[0] << 8) | b[1]


def vecmat(q, M):
    cols = len(M[0])
    out = [0] * cols
    for i in range(len(q)):
        qi = q[i]
        if qi:
            row = M[i]
            for j in range(cols):
                out[j] += qi * row[j]
    return [x % P for x in out]


def sig(g4, R):
    return (g4[0] + 2 * g4[1] + 3 * g4[2] + 4 * g4[3] + 5 * R) % P


def build_q(vals):
    g = [(int(x) % P) for x in vals]
    R = 1 + rnd16() % 30000
    return g + [R, sig(g, R)]


def s_ok(q):
    return (q[0] + 2 * q[1] + 3 * q[2] + 4 * q[3] + 5 * q[4] - q[5]) % P == 0


def signed(x):
    return x - P if x > HALF else x


def encrypt(q, ver, tx):
    if ver == 1:
        return vecmat(q, tx["v1"]["E"])
    a = vecmat(q, tx["v2"]["A"])
    t = [rnd16() % P, rnd16() % P]
    f = vecmat(t, tx["v2"]["F"])
    return [(x + y) % P for x, y in zip(a, f)]


def decrypt(c, ver, rx):
    return vecmat(c, rx["v1"]["D"] if ver == 1 else rx["v2"]["D"])


def hmac_sha256(key, msg):
    import hashlib
    if len(key) > 64:
        key = hashlib.sha256(key).digest()
    key = key + b"\x00" * (64 - len(key))
    ipad = bytes([b ^ 0x36 for b in key])
    opad = bytes([b ^ 0x5C for b in key])
    return hashlib.sha256(opad + hashlib.sha256(ipad + msg).digest()).digest()


def mac_tag(keyhex, f, t, ver, boot, seq, g, i, n, c):
    key = bytes([int(keyhex[j:j + 2], 16) for j in range(0, len(keyhex), 2)])
    msg = "%s|%s|%d|%d|%d|%s|%d|%d|%s" % (f, t, ver, boot, seq, g, i, n, ",".join([str(x) for x in c]))
    d = hmac_sha256(key, msg.encode())
    return "".join(["%02x" % b for b in d[:8]])


class Device:
    """One token (ESP32). IO is injected so the same code runs on hardware and in the simulator.
    http(method, path, body_or_None) -> (status, json_or_None);  emit(line) writes a serial line."""

    def __init__(self, keys, cfg, http, emit, led=None, status=None):
        self.k = keys
        self.cfg = cfg
        self.node = keys["node"]
        self.peer = keys["peer"]
        self.http = http
        self.emit = emit
        self.led = led or (lambda s: None)
        self.status = status or (lambda: {"wifi": True, "ip": ""})
        self.boot = rnd16()
        self.seq = 0
        self.seen = {}
        self.relay_ok = False
        self.last_poll = 0
        self.led_off_at = 0
        self.poll_ms = cfg.get("poll_ms", 400)

    # ---- info -------------------------------------------------------
    def info(self):
        st = self.status()
        return {"node": self.node, "peer": self.peer, "fw": FW, "vers": [1, 2], "boot": self.boot,
                "wifi": st.get("wifi", False), "ip": st.get("ip", ""), "relay": self.relay_ok}

    def hello(self):
        self.emit("HSDA_READY:" + json.dumps(self.info()))

    # ---- crypto -----------------------------------------------------
    def make_packet(self, vals, g, i, n, ver, hold, ln):
        if ver not in (1, 2):
            raise ValueError("ver")
        vals = [int(x) for x in vals][:4]
        vals += [0] * (4 - len(vals))
        for x in vals:
            if x < -HALF or x > HALF:
                raise ValueError("value out of range +-32768")
        t0 = ticks_us()
        q = build_q(vals)
        c = encrypt(q, ver, self.k["tx"])
        enc_us = ticks_diff(ticks_us(), t0)
        self.seq += 1
        pkt = {"f": self.node, "t": self.peer, "g": g, "i": i, "n": n, "ver": ver, "boot": self.boot,
               "seq": self.seq, "c": c, "hold": 1 if hold else 0, "ln": ln, "enc_us": enc_us}
        if ver == 2:
            pkt["mac"] = mac_tag(self.k["tx"]["mac"], self.node, self.peer, ver, self.boot, self.seq, g, i, n, c)
        return pkt

    def open_packet(self, m):
        """Decrypt + verify one delivered packet. Returns a result dict (never raises)."""
        t0 = ticks_us()
        res = {"ok": False, "f": m.get("f"), "g": m.get("g"), "i": m.get("i", 0), "n": m.get("n", 1),
               "ver": m.get("ver", 1), "op": m.get("op", "fwd"), "cnt": m.get("cnt", 1), "ln": m.get("ln", 0),
               "did": m.get("did"), "checks": {"S": None, "mac": None, "seq": None}}
        try:
            ver = int(m.get("ver", 1))
            c = [int(x) % P for x in m["c"]]
            if ver not in DIM or len(c) != DIM[ver]:
                res["reason"] = "BAD_FORMAT"
                return res
            ck = res["checks"]
            fwd = m.get("op", "fwd") == "fwd"
            if ver == 2 and fwd:
                want = mac_tag(self.k["rx"]["mac"], m["f"], self.node, ver, int(m["boot"]), int(m["seq"]),
                               m["g"], int(m["i"]), int(m["n"]), c)
                ck["mac"] = (want == m.get("mac"))
                if not ck["mac"]:
                    res["reason"] = "MAC_FAIL"
                if ck["mac"]:
                    last = self.seen.get((m["f"], int(m["boot"])), 0)
                    ck["seq"] = int(m["seq"]) > last
                    if not ck["seq"]:
                        res["reason"] = "REPLAY"
            q = decrypt(c, ver, self.k["rx"])
            ck["S"] = s_ok(q)
            if not ck["S"] and "reason" not in res:
                res["reason"] = "S_MISMATCH"
            if "reason" not in res:
                res["ok"] = True
                res["v"] = [signed(x) for x in q[:4]]
                if ver == 2 and fwd:
                    self.seen[(m["f"], int(m["boot"]))] = int(m["seq"])
        except Exception as e:
            res["reason"] = "BAD_FORMAT"
            res["err"] = str(e)
        res["dec_us"] = ticks_diff(ticks_us(), t0)
        return res

    # ---- serial protocol + relay polling -----------------------------
    def handle_line(self, line):
        line = line.strip()
        if not line:
            return
        if line == "PING":
            self.emit("PONG:" + json.dumps(self.info()))
        elif line.startswith("TX:"):
            try:
                req = json.loads(line[3:])
            except Exception:
                self.emit("TXERR:bad json")
                return
            self._tx(req)
        else:
            self.emit("LOG:unknown command")

    def _tx(self, req):
        try:
            pkt = self.make_packet(req["v"], str(req.get("g", "m")), int(req.get("i", 0)), int(req.get("n", 1)),
                                   int(req.get("ver", 2)), req.get("hold", 0), int(req.get("ln", 0)))
        except Exception as e:
            self.emit("TXERR:" + str(e))
            return
        self.led("tx")
        try:
            st, _ = self.http("POST", "/api/upload", pkt)
        except Exception as e:
            self.relay_ok = False
            self.led("err")
            self.led_off_at = ticks_ms() + 800
            self.emit("TXERR:relay unreachable (" + str(e) + ")")
            return
        self.relay_ok = (st == 200)
        self.led("ok" if st == 200 else "err")
        self.led_off_at = ticks_ms() + 500
        if st == 200:
            self.emit("TXOK:" + json.dumps({"g": pkt["g"], "i": pkt["i"], "n": pkt["n"], "seq": pkt["seq"],
                                            "ver": pkt["ver"], "hold": pkt["hold"], "enc_us": pkt["enc_us"],
                                            "c": pkt["c"], "bytes": len(json.dumps(pkt))}))
        else:
            self.emit("TXERR:relay HTTP %d" % st)

    def tick(self):
        now = ticks_ms()
        if self.led_off_at and ticks_diff(now, self.led_off_at) >= 0:
            self.led("off")
            self.led_off_at = 0
        if ticks_diff(now, self.last_poll) < self.poll_ms:
            return
        self.last_poll = now
        for _ in range(6):
            try:
                st, res = self.http("GET", "/api/poll?node=" + self.node, None)
            except Exception:
                self.relay_ok = False
                self.last_poll = ticks_add(ticks_ms(), 2500)   # back off: keep serial responsive
                return
            self.relay_ok = (st == 200)
            if not (st == 200 and res and res.get("msg")):
                return
            self._rx(res["msg"])

    def _rx(self, msg):
        r = self.open_packet(msg)
        if r["ok"]:
            self.emit("RX:" + json.dumps(r))
            self.led("ok")
        else:
            self.emit("RXERR:" + json.dumps(r))
            self.led("err")
        self.led_off_at = ticks_ms() + 1500
        try:
            self.http("POST", "/api/ack", {"node": self.node, "did": r.get("did"), "ok": r["ok"],
                                           "reason": r.get("reason", ""), "dec_us": r["dec_us"]})
        except Exception:
            pass
