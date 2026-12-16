# console_app.py - HSDA Console: one app for BOTH laptops (send + receive through the ESP32 token).
#   python console_app.py              open the UI in an app-style window
#   python console_app.py --no-window  just serve (for testing)
# Packaged to HSDA-Console.exe by build_exe.bat.
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

from flask import Flask, jsonify, request, send_file

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "firmware")]
import hsda_lib  # noqa: E402

try:
    import serial
    from serial.tools import list_ports
except ImportError:  # pragma: no cover
    serial = None


# talk to the relay directly, never through a Windows/system proxy
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def res_path(name):
    base = getattr(sys, "_MEIPASS", HERE)
    return os.path.join(base, name)


app = Flask(__name__)
lock = threading.RLock()
EVENTS = []
S = {"link": None, "mode": "none", "port": "", "info": {}, "relay": "http://10.42.0.1:5000", "relay_up": False, "relay_err": "",
     "busy": 0, "last_hit": 0, "eid": 0, "gid_seq": 0, "keys": {},
     "stats": {"sent": 0, "chunks": 0, "verified": 0, "rejected": 0, "enc_us": None, "dec_us": None, "bytes": None,
               "last_c": None, "last_ver": None}}
ASM = {}
FAILED = {}
TXQ = []
TXQ_CV = threading.Condition()
TX_WAIT = {"ev": threading.Event(), "res": None}


def ev(kind, **kw):
    with lock:
        S["eid"] += 1
        e = {"id": S["eid"], "ts": time.time(), "kind": kind}
        e.update(kw)
        EVENTS.append(e)
        del EVENTS[:-400]
    return e


# ------------------------------------------------------------------ links
class SerialLink:
    def __init__(self, port, on_line):
        self.on_line = on_line
        self.ser = serial.Serial()
        self.ser.port, self.ser.baudrate, self.ser.timeout = port, 115200, 0.15
        self.ser.dtr = False
        self.ser.rts = False
        self.ser.open()
        self.alive = True
        threading.Thread(target=self._rd, daemon=True).start()

    def _rd(self):
        buf = b""
        while self.alive:
            try:
                d = self.ser.read(self.ser.in_waiting or 1)
            except Exception as e:
                if self.alive:
                    ev("log", text="serial error: %s" % e)
                    self.on_line("LOG:serial disconnected")
                break
            if not d:
                continue
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                self.on_line(line.decode(errors="ignore").strip())

    def write(self, line):
        self.ser.write((line + "\n").encode())

    def close(self):
        self.alive = False
        try:
            self.ser.close()
        except Exception:
            pass


class SimLink:
    """Software token: runs the very same hsda_lib.Device as the ESP32 firmware."""

    def __init__(self, keys, relay, on_line):
        self.on_line = on_line
        self.relay = relay
        self.q = []
        self.cv = threading.Condition()
        self.alive = True
        self.dev = hsda_lib.Device(keys, {"poll_ms": 400}, self._http, on_line, None,
                                   lambda: {"wifi": True, "ip": "sim"})
        threading.Thread(target=self._run, daemon=True).start()

    def _http(self, method, path, body):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(S["relay"].rstrip("/") + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with _OPENER.open(req, timeout=4) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            return e.code, None

    def _run(self):
        self.dev.hello()
        while self.alive:
            with self.cv:
                lines, self.q = self.q, []
            for ln in lines:
                self.dev.handle_line(ln)
            try:
                self.dev.tick()
            except Exception:
                pass
            time.sleep(0.03)

    def write(self, line):
        with self.cv:
            self.q.append(line)

    def close(self):
        self.alive = False


def find_keys(node):
    names = ["keys_%s.json" % node]
    dirs = [os.getcwd(), HERE, os.path.join(HERE, ".."), os.path.dirname(sys.executable), os.path.join(HERE, "..", "keys")]
    for d in dirs:
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    return None


# ------------------------------------------------------------------ protocol handling
def on_line(line):
    if not line:
        return
    head, _, rest = line.partition(":")
    try:
        if head in ("HSDA_READY", "PONG"):
            S["info"] = json.loads(rest)
            ev("status", info=S["info"])
        elif head == "TXOK":
            r = json.loads(rest)
            st = S["stats"]
            st.update({"enc_us": r["enc_us"], "bytes": r["bytes"], "last_c": r["c"], "last_ver": r["ver"]})
            st["chunks"] += 1
            TX_WAIT["res"] = {"ok": True, **r}
            TX_WAIT["ev"].set()
            ev("tx", **r)
        elif head == "TXERR":
            TX_WAIT["res"] = {"ok": False, "err": rest}
            TX_WAIT["ev"].set()
            ev("log", text="TX error: " + rest, level="err")
        elif head == "RX":
            handle_rx(json.loads(rest), True)
        elif head == "RXERR":
            handle_rx(json.loads(rest), False)
        else:
            ev("log", text=line)
    except Exception as e:
        ev("log", text="bad line from token: %s (%s)" % (line[:80], e), level="err")


def printable(vs):
    return "".join(chr(c) for c in vs if 32 <= c <= 126)


def handle_rx(r, ok):
    key = (r.get("f"), r.get("g"))
    st = S["stats"]
    st["dec_us"] = r.get("dec_us")
    with lock:
        if not ok:
            ASM.pop(key, None)
            now = time.time()
            if now - FAILED.get(key, 0) < 0.7:      # one alert per burst of rejected chunks
                FAILED[key] = now
                return
            FAILED[key] = now
            st["rejected"] += 1
            ev("inbox", ok=False, f=r.get("f"), g=r.get("g"), reason=r.get("reason"), checks=r.get("checks"),
               ver=r.get("ver"), op=r.get("op"), dec_us=r.get("dec_us"))
            return
        a = ASM.setdefault(key, {"n": r["n"], "chunks": {}, "r": r})
        a["chunks"][r["i"]] = r["v"]
        if len(a["chunks"]) < a["n"]:
            return
        ASM.pop(key, None)
        st["verified"] += 1
        chunks = [a["chunks"][i] for i in sorted(a["chunks"])]
        if chunks[0][0] == hsda_lib.TEXT_FLAG:
            body = {"type": "text", "text": "".join(printable(c[1:]) for c in chunks).rstrip()}
        else:
            vals = [x for c in chunks for x in c]
            ln = r.get("ln") or 0
            body = {"type": "numbers", "values": vals[:ln] if 0 < ln <= len(vals) else vals}
        ev("inbox", ok=True, f=r.get("f"), g=r.get("g"), ver=r.get("ver"), op=r.get("op"), cnt=r.get("cnt", 1),
           checks=r.get("checks"), dec_us=r.get("dec_us"), **body)


# ------------------------------------------------------------------ sending
def build_chunks(kind, payload):
    if kind == "text":
        s = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in str(payload))[:600]
        if not s:
            raise ValueError("type a message first")
        n = len(s)
        s += " " * ((3 - len(s) % 3) % 3)
        return [[hsda_lib.TEXT_FLAG, ord(s[i]), ord(s[i + 1]), ord(s[i + 2])] for i in range(0, len(s), 3)], n
    if kind == "value":
        return [[int(str(payload).strip()), 0, 0, 0]], 1
    if kind == "line":
        nums = [int(x) for x in re.split(r"[\s,;]+", str(payload).strip()) if x]
        if not nums or len(nums) > 400:
            raise ValueError("enter 1-400 whole numbers")
        return [(nums[i:i + 4] + [0] * 4)[:4] for i in range(0, len(nums), 4)], len(nums)
    raise ValueError("unknown kind")


def sender_loop():
    while True:
        with TXQ_CV:
            while not TXQ:
                TXQ_CV.wait()
            job = TXQ.pop(0)
        try:
            run_job(job)
        except Exception as e:  # never let the worker die
            ev("log", text="send failed: %s" % e, level="err")
            with lock:
                S["busy"] = max(0, S["busy"] - 1)


def run_job(job):
    link = S["link"]
    ok = False
    try:
        if link is None:
            ev("log", text="not connected - message dropped", level="err")
            return
        gid = job["gid"]
        n = len(job["chunks"])
        ok = True
        for i, vals in enumerate(job["chunks"]):
            if any(x < -32768 or x > 32768 for x in vals):
                ev("log", text="value out of range (+-32768)", level="err")
                ok = False
                break
            TX_WAIT["ev"].clear()
            TX_WAIT["res"] = None
            link.write("TX:" + json.dumps({"v": vals, "g": gid, "i": i, "n": n, "ver": job["ver"],
                                           "hold": job["hold"], "ln": job["ln"]}))
            if not TX_WAIT["ev"].wait(10) or not (TX_WAIT["res"] or {}).get("ok"):
                ev("log", text="token did not confirm the packet (Wi-Fi / relay?)", level="err")
                ok = False
                break
        if ok:
            S["stats"]["sent"] += 1
            ev("sent", g=gid, mkind=job["kind"], preview=job["preview"], ver=job["ver"], hold=job["hold"], n=n)
    finally:
        with lock:
            S["busy"] = max(0, S["busy"] - 1)


# ------------------------------------------------------------------ routes
@app.get("/")
def index():
    return send_file(res_path("console_ui.html"))


def ports():
    if serial is None:
        return []
    out = []
    for p in list_ports.comports():
        if "bluetooth" in (p.description or "").lower():
            continue
        out.append({"device": p.device, "desc": p.description, "hwid": p.hwid})
    return out


@app.get("/api/ports")
def api_ports():
    return jsonify({"ports": ports(), "keys": {n: bool(S["keys"].get(n) or find_keys(n)) for n in "AB"}})


@app.post("/api/scan")
def api_scan():
    found = []
    for p in ports():
        try:
            s = serial.Serial()
            s.port, s.baudrate, s.timeout = p["device"], 115200, 0.3
            s.dtr = s.rts = False
            s.open()
        except Exception:
            continue
        try:
            s.write(b"PING\n")
            end = time.time() + 1.6
            while time.time() < end:
                line = s.readline().decode(errors="ignore").strip()
                if line.startswith(("PONG:", "HSDA_READY:")):
                    found.append({"device": p["device"], "node": json.loads(line.split(":", 1)[1]).get("node")})
                    break
        finally:
            s.close()
    return jsonify({"found": found})


def disconnect():
    link = S["link"]
    S["link"], S["mode"], S["port"], S["info"] = None, "none", "", {}
    if link:
        link.close()
    ASM.clear()


def ping_until_ready(link):
    for _ in range(12):
        time.sleep(2.0)
        if S["link"] is not link or S["info"].get("node"):
            return
        try:
            link.write("PING")
        except Exception:
            return


@app.post("/api/connect")
def api_connect():
    d = request.get_json(force=True, silent=True) or {}
    with lock:
        disconnect()
        try:
            if d.get("sim"):
                node = d.get("node", "A")
                keys = S["keys"].get(node)
                if keys is None:
                    kp = find_keys(node)
                    if not kp:
                        return jsonify({"error": "no keys for node %s - press 'Load keys...' and pick keys_%s.json" % (node, node)}), 400
                    with open(kp) as f:
                        keys = json.load(f)
                S["link"] = SimLink(keys, S["relay"], on_line)
                S["mode"], S["port"] = "sim", "software token"
            else:
                S["link"] = SerialLink(d["port"], on_line)
                S["mode"], S["port"] = "serial", d["port"]
                S["link"].write("PING")
                threading.Thread(target=ping_until_ready, args=(S["link"],), daemon=True).start()
        except Exception as e:
            disconnect()
            return jsonify({"error": str(e)}), 400
    ev("log", text="connected via %s" % S["port"])
    return jsonify({"ok": True})


@app.post("/api/keys")
def api_keys():
    k = (request.get_json(force=True, silent=True) or {}).get("keys") or {}
    try:
        assert k["node"] in ("A", "B") and k["peer"] in ("A", "B") and "tx" in k and "rx" in k
        assert "E" in k["tx"]["v1"] and "A" in k["tx"]["v2"] and "D" in k["rx"]["v2"] and k["tx"]["mac"] and k["rx"]["mac"]
    except Exception:
        return jsonify({"error": "that is not an HSDA keys_A/keys_B.json file"}), 400
    S["keys"][k["node"]] = k
    return jsonify({"ok": True, "node": k["node"]})


@app.post("/api/disconnect")
def api_disconnect():
    with lock:
        disconnect()
    ev("log", text="disconnected")
    return jsonify({"ok": True})


@app.post("/api/relay")
def api_relay():
    url = (request.get_json(force=True, silent=True) or {}).get("url", "").strip().rstrip("/")
    if not re.match(r"^https?://[\w.\-]+(:\d+)?$", url):
        return jsonify({"error": "use a URL like http://10.69.21.58:5000"}), 400
    S["relay"] = url
    S["relay_up"] = False
    return jsonify({"ok": True})


@app.post("/api/send")
def api_send():
    d = request.get_json(force=True, silent=True) or {}
    if S["link"] is None:
        return jsonify({"error": "connect a token first"}), 400
    try:
        chunks, ln = build_chunks(d.get("kind"), d.get("payload", ""))
        ver = 1 if int(d.get("ver", 2)) == 1 else 2
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    prev = d.get("payload", "")
    with lock:
        S["gid_seq"] += 1
        gid = "%x_%d" % (int(time.time() * 1000 % 0xFFFFFFFF), S["gid_seq"])
        S["busy"] += 1
    with TXQ_CV:
        TXQ.append({"gid": gid, "chunks": chunks, "ln": ln, "ver": ver, "hold": 1 if d.get("hold") else 0,
                    "kind": d.get("kind"), "preview": str(prev)[:80]})
        TXQ_CV.notify()
    return jsonify({"ok": True, "chunks": len(chunks)})


@app.get("/api/events")
def api_events():
    S["last_hit"] = time.time()
    since = int(request.args.get("since", 0))
    with lock:
        evs = [e for e in EVENTS if e["id"] > since]
        state = {"mode": S["mode"], "port": S["port"], "info": S["info"], "relay": S["relay"],
                 "relay_up": S["relay_up"], "relay_err": S["relay_err"], "busy": S["busy"], "stats": S["stats"], "last": S["eid"]}
    return jsonify({"events": evs, "state": state})


def relay_watch():
    while True:
        try:
            with _OPENER.open(S["relay"] + "/api/health", timeout=3) as r:
                S["relay_up"] = r.status == 200
                S["relay_err"] = "" if r.status == 200 else "HTTP %d" % r.status
        except Exception as e:
            S["relay_up"] = False
            S["relay_err"] = "%s -> %s" % (S["relay"], getattr(e, "reason", e))
        time.sleep(3)


def idle_watch():
    while True:
        time.sleep(3)
        if S["last_hit"] and time.time() - S["last_hit"] > 300:
            os._exit(0)


def open_window(url):
    pf = [os.environ.get("ProgramFiles(x86)", ""), os.environ.get("ProgramFiles", ""), os.environ.get("LOCALAPPDATA", "")]
    for base in pf:
        for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            exe = os.path.join(base, rel)
            if base and os.path.isfile(exe):
                subprocess.Popen([exe, "--app=" + url, "--window-size=1380,880"])
                return
    webbrowser.open(url)


def main():
    if sys.stdout is None:          # windowed PyInstaller build has no console
        sys.stdout = sys.stderr = open(os.devnull, "w")
    from werkzeug.serving import make_server
    port = 8765
    srv = None
    import socket
    for p in range(8765, 8790):
        try:
            # Windows lets SO_REUSEADDR sockets share a port, so probe with an exclusive bind first.
            probe = socket.socket()
            probe.bind(("127.0.0.1", p))
            probe.close()
            srv = make_server("127.0.0.1", p, app, threaded=True)
            port = p
            break
        except OSError:
            continue
    threading.Thread(target=sender_loop, daemon=True).start()
    threading.Thread(target=relay_watch, daemon=True).start()
    if "--no-window" not in sys.argv:
        threading.Thread(target=idle_watch, daemon=True).start()
        threading.Timer(0.6, open_window, ["http://127.0.0.1:%d/" % port]).start()
    print("HSDA Console on http://127.0.0.1:%d/" % port)
    srv.serve_forever()


if __name__ == "__main__":
    main()
