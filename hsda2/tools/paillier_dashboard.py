#!/usr/bin/env python3
"""
paillier_dashboard.py - Live 2048-bit Paillier Homomorphic Encryption Comparison Dashboard.
Zero external dependencies (Python 3 stdlib only: http.server + real 2048-bit Paillier).

Run on the secondary Ubuntu laptop:
    python3 paillier_dashboard.py            # serves on http://0.0.0.0:5001
    python3 paillier_dashboard.py 5002       # custom port
"""
import json
import math
import platform
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# ------------------------------------------------------------------ prime generation
SMALL_PRIMES = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
    241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331,
]


def is_probable_prime(n, rounds=16):
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits):
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(cand):
            return cand


# ------------------------------------------------------------------ real Paillier-2048
class Paillier:
    def __init__(self, bits=2048):
        self.bits = bits
        t0 = time.perf_counter()
        half = bits // 2
        while True:
            p = gen_prime(half)
            q = gen_prime(half)
            if p != q and math.gcd(p * q, (p - 1) * (q - 1)) == 1:
                break
        self.n = p * q
        self.n2 = self.n * self.n
        self.half_n = self.n // 2
        self.lam = math.lcm(p - 1, q - 1)
        self.mu = pow(self.lam, -1, self.n)
        self.keygen_ms = round((time.perf_counter() - t0) * 1e3, 2)
        self.raw_bytes = (self.n2.bit_length() + 7) // 8
        self.n_digits = len(str(self.n))

    def _L(self, u):
        return (u - 1) // self.n

    def encrypt(self, m):
        t0 = time.perf_counter()
        m_mod = m % self.n
        while True:
            r = secrets.randbelow(self.n - 2) + 2
            if math.gcd(r, self.n) == 1:
                break
        c = ((1 + m_mod * self.n) * pow(r, self.n, self.n2)) % self.n2
        dt_ms = round((time.perf_counter() - t0) * 1e3, 2)
        return c, dt_ms

    def blind_add(self, c1, c2):
        t0 = time.perf_counter()
        c_sum = (c1 * c2) % self.n2
        dt_us = round((time.perf_counter() - t0) * 1e6, 2)
        return c_sum, dt_us

    def blind_scale(self, c, k):
        t0 = time.perf_counter()
        if k < 0:
            c = pow(c, -1, self.n2)
            k = -k
        c_scl = pow(c, k, self.n2)
        dt_us = round((time.perf_counter() - t0) * 1e6, 2)
        return c_scl, dt_us

    def decrypt(self, c):
        t0 = time.perf_counter()
        u = pow(c, self.lam, self.n2)
        m = (self._L(u) * self.mu) % self.n
        if m > self.half_n:
            m -= self.n
        dt_ms = round((time.perf_counter() - t0) * 1e3, 2)
        return m, dt_ms


# ------------------------------------------------------------------ state
LOCK = threading.RLock()
PAILLIER = None
STATE = {
    "host": socket.gethostname(),
    "cpu": platform.machine() + " (" + platform.system() + ")",
    "last_add": None,
    "last_scale": None,
    "last_tamper": None,
    "last_c1_int": None,
    "last_a": 72,
    "logs": [],
    "stats": {"enc_ms": [], "add_us": [], "dec_ms": [], "ops": 0},
}


def add_log(kind, text):
    STATE["logs"].append({"ts": time.strftime("%H:%M:%S"), "kind": kind, "text": text})
    del STATE["logs"][:-80]


def avg(arr):
    return round(sum(arr) / len(arr), 2) if arr else None


def init_keys(bits=2048):
    global PAILLIER
    with LOCK:
        PAILLIER = Paillier(bits=bits)
        STATE["last_c1_int"] = None
        add_log("sys", f"Generated real {bits}-bit Paillier keypair in {PAILLIER.keygen_ms} ms (n={PAILLIER.n_digits} digits, n^2={PAILLIER.raw_bytes} B)")


def do_add(a, b):
    with LOCK:
        c1, e1 = PAILLIER.encrypt(a)
        c2, e2 = PAILLIER.encrypt(b)
        csum, add_us = PAILLIER.blind_add(c1, c2)
        dec, dec_ms = PAILLIER.decrypt(csum)
        s1, s2, ssum = str(c1), str(c2), str(csum)
        STATE["last_c1_int"] = c1
        STATE["last_a"] = a
        STATE["stats"]["enc_ms"].extend([e1, e2])
        STATE["stats"]["add_us"].append(add_us)
        STATE["stats"]["dec_ms"].append(dec_ms)
        STATE["stats"]["ops"] += 1
        for k in ("enc_ms", "add_us", "dec_ms"):
            del STATE["stats"][k][:-40]
        res = {
            "a": a, "b": b, "expected": a + b, "decrypted": dec, "ok": dec == a + b,
            "enc1_ms": e1, "enc2_ms": e2, "add_us": add_us, "dec_ms": dec_ms,
            "c1_full": s1, "c2_full": s2, "csum_full": ssum,
            "c1_digits": len(s1), "c2_digits": len(s2), "csum_digits": len(ssum),
            "raw_bytes": PAILLIER.raw_bytes,
        }
        STATE["last_add"] = res
        add_log("op", f"Blind Add: E({a}) * E({b}) mod n^2 -> {dec} in {add_us} us (enc {e1}/{e2} ms, dec {dec_ms} ms)")
        return res


def do_scale(a, k):
    with LOCK:
        c1, e1 = PAILLIER.encrypt(a)
        cscl, scl_us = PAILLIER.blind_scale(c1, k)
        dec, dec_ms = PAILLIER.decrypt(cscl)
        STATE["last_c1_int"] = c1
        STATE["last_a"] = a
        STATE["stats"]["enc_ms"].append(e1)
        STATE["stats"]["dec_ms"].append(dec_ms)
        STATE["stats"]["ops"] += 1
        res = {
            "a": a, "k": k, "expected": a * k, "decrypted": dec, "ok": dec == a * k,
            "enc_ms": e1, "scale_us": scl_us, "dec_ms": dec_ms,
            "cscl_full": str(cscl), "digits": len(str(cscl)),
        }
        STATE["last_scale"] = res
        add_log("op", f"Blind Scale: E({a})^{k} mod n^2 -> {dec} in {scl_us} us (dec {dec_ms} ms)")
        return res


def do_tamper(a, delta=99):
    with LOCK:
        c1, e1 = PAILLIER.encrypt(a)
        c_naive = (c1 + delta) % PAILLIER.n2
        dec_naive, _ = PAILLIER.decrypt(c_naive)
        c_mall = (c1 * (1 + delta * PAILLIER.n)) % PAILLIER.n2
        dec_mall, _ = PAILLIER.decrypt(c_mall)
        s_naive = str(dec_naive)
        res = {
            "a": a, "delta": delta,
            "naive_decrypted": (s_naive[:24] + "..." + s_naive[-16:] + f" ({len(s_naive)} digits)") if len(s_naive) > 50 else s_naive,
            "malleable_decrypted": dec_mall,
            "malleable_expected": a,
        }
        STATE["last_tamper"] = res
        add_log("atk", f"Tamper on E({a}): malleable (+{delta}*n) silently decrypted to {dec_mall} with NO error raised!")
        return res


def get_state():
    with LOCK:
        st = STATE["stats"]
        return {
            "host": STATE["host"],
            "cpu": STATE["cpu"],
            "bits": PAILLIER.bits,
            "keygen_ms": PAILLIER.keygen_ms,
            "raw_bytes": PAILLIER.raw_bytes,
            "n_digits": PAILLIER.n_digits,
            "avg_enc_ms": avg(st["enc_ms"]),
            "avg_add_us": avg(st["add_us"]),
            "avg_dec_ms": avg(st["dec_ms"]),
            "ops": st["ops"],
            "last_add": STATE["last_add"],
            "last_scale": STATE["last_scale"],
            "last_tamper": STATE["last_tamper"],
            "logs": STATE["logs"][-40:],
        }


# ------------------------------------------------------------------ HTML Dashboard
HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Paillier-2048 Live Comparison Node</title>
<style>
:root{
  --bg:#080d1a; --panel:rgba(18,27,48,.82); --line:rgba(120,150,210,.18); --text:#e6edf9; --mute:#8b9bb8;
  --cyan:#38bdf8; --green:#34d399; --amber:#fbbf24; --red:#f87171; --violet:#a78bfa;
  --mono:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace;
}
*{box-sizing:border-box}
html{color-scheme:dark}
body{margin:0;font-family:'Segoe UI',system-ui,sans-serif;color:var(--text);min-height:100vh;
  background:radial-gradient(1200px 600px at 10% -10%,#3b2608 0%,transparent 55%),radial-gradient(900px 500px at 100% 0%,#2a1b5c 0%,transparent 55%),var(--bg);}
header{display:flex;align-items:center;gap:14px;padding:16px 24px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.logo{width:40px;height:40px;border-radius:10px;background:linear-gradient(135deg,var(--amber),#f97316);display:grid;place-items:center;font-weight:800;color:#140c02;font-size:18px}
h1{font-size:18px;margin:0}
.sub{font-size:12px;color:var(--mute);margin-top:2px}
.spacer{flex:1}
.pill{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid rgba(251,191,36,.45);background:rgba(251,191,36,.1);color:var(--amber)}
button{font:inherit;font-size:13px;font-weight:600;border:1px solid var(--line);color:var(--text);background:rgba(255,255,255,.07);padding:9px 14px;border-radius:9px;cursor:pointer;transition:.15s}
button:hover:not(:disabled){background:rgba(255,255,255,.14);transform:translateY(-1px)}
button:disabled{opacity:.4;cursor:not-allowed}
button.pri{background:linear-gradient(135deg,#f59e0b,#ea580c);border-color:transparent;color:#fff}
button.blu{background:linear-gradient(135deg,#0ea5e9,#6366f1);border-color:transparent;color:#fff}
button.warn{background:rgba(248,113,113,.15);border-color:rgba(248,113,113,.5);color:#fecaca}
main{padding:20px 24px;max-width:1440px;margin:auto;display:grid;gap:18px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:13px 16px}
.tile .k{font-size:11px;color:var(--mute);text-transform:uppercase;letter-spacing:.7px}
.tile .v{font-size:24px;font-weight:700;margin-top:4px;font-variant-numeric:tabular-nums}
.tile .n{font-size:11px;color:var(--mute);margin-top:2px}
.grid2{display:grid;grid-template-columns:1.25fr 1fr;gap:18px}
@media(max-width:1000px){.grid2{grid-template-columns:1fr}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px;backdrop-filter:blur(8px)}
.card h2{margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:.9px;color:var(--amber);display:flex;align-items:center;gap:8px}
.card h2 small{color:var(--mute);text-transform:none;letter-spacing:0;font-weight:500}
.inputs{display:flex;flex-wrap:wrap;gap:10px;align-items:end;margin-bottom:14px}
.inputs label{font-size:11px;color:var(--mute);text-transform:uppercase;display:block;margin-bottom:4px}
input[type=number]{width:110px;background:rgba(0,0,0,.35);border:1px solid var(--line);color:var(--text);border-radius:8px;padding:8px 10px;font:inherit;font-size:14px;font-family:var(--mono)}
.box{background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin-top:10px}
.box.ok{border-color:rgba(52,211,153,.45);background:rgba(52,211,153,.06)}
.box.bad{border-color:rgba(248,113,113,.55);background:rgba(248,113,113,.09)}
.mono{font-family:var(--mono)}
.wall{font-family:var(--mono);font-size:11px;color:#fcd34d;word-break:break-all;background:rgba(0,0,0,.45);padding:10px;border-radius:8px;border:1px solid rgba(251,191,36,.25);max-height:190px;overflow:auto;line-height:1.45;margin-top:8px}
.hsda-wall{font-family:var(--mono);font-size:12px;color:#6ee7b7;background:rgba(52,211,153,.08);padding:10px;border-radius:8px;border:1px solid rgba(52,211,153,.3);margin-top:8px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{color:var(--mute);font-weight:600;text-align:left;padding:8px;border-bottom:1px solid var(--line);font-size:11px;text-transform:uppercase}
td{padding:8px;border-bottom:1px solid rgba(120,150,210,.09)}
.ok-t{color:var(--green);font-weight:700} .no-t{color:var(--red);font-weight:700} .am-t{color:var(--amber);font-weight:700}
.bar{height:13px;border-radius:6px;background:rgba(255,255,255,.08);overflow:hidden}
.bar i{display:block;height:100%;border-radius:6px}
.note{font-size:12px;color:var(--mute);line-height:1.5}
#log{max-height:170px;overflow:auto;font-family:var(--mono);font-size:12px;line-height:1.65}
.k-op{color:var(--cyan)} .k-atk{color:var(--red)} .k-sys{color:var(--amber)}
</style>
</head>
<body>
<header>
  <div class="logo">P</div>
  <div>
    <h1>Paillier-2048 Live Comparison Node <span style="color:var(--mute);font-weight:500" id="hostLbl"></span></h1>
    <div class="sub">Real 2048-bit Additive Homomorphic Encryption (mod n&sup2; = 4096-bit) &middot; Live Baseline vs. HSDA v2</div>
  </div>
  <div class="spacer"></div>
  <span class="pill" id="keyBadge">2048-bit Key Ready</span>
  <button id="bKeygen">Regenerate 2048-bit Keys</button>
</header>

<main>
  <section class="tiles" id="tiles"></section>

  <div class="grid2">
    <section class="card">
      <h2>Live Homomorphic Execution <small>real 4096-bit modular arithmetic on this machine</small></h2>
      <div class="inputs">
        <div><label>Value A</label><input type="number" id="inA" value="72"></div>
        <div><label>Value B</label><input type="number" id="inB" value="-15"></div>
        <div><label>Scalar k</label><input type="number" id="inK" value="2"></div>
        <button class="pri" id="bAdd">Encrypt &amp; Blind Add (A + B)</button>
        <button class="blu" id="bScale">Blind Scale (k &times; A)</button>
        <button class="warn" id="bTamper">Simulate Tamper Attack</button>
      </div>
      <div id="addOut"></div>
      <div id="scaleOut"></div>
      <div id="tamperOut"></div>
    </section>

    <section class="card">
      <h2 style="color:var(--cyan)">Side-by-Side: Paillier-2048 (Live Here) vs. HSDA v2</h2>
      <table id="cmp"></table>
      <div style="margin-top:14px">
        <div class="note" style="margin-bottom:6px"><b style="color:var(--text)">Raw Ciphertext Size per Value</b> (32&times; smaller in HSDA v2)</div>
        <div style="display:flex;align-items:center;gap:10px;margin:6px 0;font-size:12px"><span style="width:96px;color:var(--mute)">HSDA v1</span><div class="bar" style="flex:1"><i style="width:2.5%;background:#34d399"></i></div><span class="mono" style="width:52px">12 B</span></div>
        <div style="display:flex;align-items:center;gap:10px;margin:6px 0;font-size:12px"><span style="width:96px;color:var(--mute)">HSDA v2</span><div class="bar" style="flex:1"><i style="width:3.2%;background:#2dd4bf"></i></div><span class="mono" style="width:52px">16 B</span></div>
        <div style="display:flex;align-items:center;gap:10px;margin:6px 0;font-size:12px"><span style="width:96px;color:var(--mute)">Paillier-2048</span><div class="bar" style="flex:1"><i style="width:100%;background:#fbbf24"></i></div><span class="mono" style="width:52px">512 B</span></div>
      </div>
      <div class="box" style="margin-top:14px">
        <div class="note"><b style="color:var(--text)">Visual Size Contrast:</b></div>
        <div class="hsda-wall"><b>HSDA v2 (16 bytes raw, 8 small integers):</b><br>[41821, 9032, 55104, 1829, 60211, 7741, 31902, 48812]</div>
        <div class="wall" id="fullWall">Run an encryption on the left to view the full 1,233-digit Paillier-2048 ciphertext wall here.</div>
      </div>
    </section>
  </div>

  <section class="card">
    <h2>Live Execution Log</h2>
    <div id="log"></div>
  </section>
</main>

<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const shortN=s=>s.length>64?`${s.slice(0,26)}...(${s.length} digits)...${s.slice(-22)}`:s;

async function api(path, body){
  const r=await fetch(path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
  return r.json();
}

function render(S){
  $('#hostLbl').textContent=`- ${S.host} (${S.cpu})`;
  $('#keyBadge').textContent=`${S.bits}-bit Key Ready (${S.keygen_ms} ms)`;
  const T=(k,v,n,cls='')=>`<div class="tile"><div class="k">${k}</div><div class="v ${cls}">${v}</div><div class="n">${n}</div></div>`;
  $('#tiles').innerHTML=
    T('Key Generation',S.keygen_ms+' ms',`n = ${S.n_digits} digits`,'am-t')+
    T('Avg Encrypt',S.avg_enc_ms!=null?S.avg_enc_ms+' ms':'-','Ubuntu CPU (4096-bit modexp)','am-t')+
    T('Blind Add',S.avg_add_us!=null?S.avg_add_us+' µs':'-','C1 * C2 mod n² (0 keys)','ok-t')+
    T('Avg Decrypt',S.avg_dec_ms!=null?S.avg_dec_ms+' ms':'-','private key modexp','am-t')+
    T('Ciphertext Size',S.raw_bytes+' B','~1,233 decimal digits (32x HSDA)','no-t')+
    T('Live Ops Run',S.ops,'real Paillier computations');

  if(S.last_add){
    const x=S.last_add;
    $('#addOut').innerHTML=`<div class="box ok">
      <div style="font-weight:700;margin-bottom:6px">Blind Addition Result: <span class="ok-t">${x.a} + (${x.b}) = ${x.decrypted}</span> ${x.ok?'&#10004; VERIFIED MATH':'&#10008; MISMATCH'}</div>
      <div class="note mono">E(${x.a}) [${x.enc1_ms} ms, ${x.c1_digits} digits]: ${shortN(x.c1_full)}</div>
      <div class="note mono">E(${x.b}) [${x.enc2_ms} ms, ${x.c2_digits} digits]: ${shortN(x.c2_full)}</div>
      <div class="note mono" style="color:#bae6fd;margin-top:4px">C_sum = (C1 * C2) mod n&sup2; [${x.add_us} &micro;s, 0 keys] &rarr; Decrypt [${x.dec_ms} ms] = <b>${x.decrypted}</b></div>
    </div>`;
    $('#fullWall').innerHTML=`<b>Paillier-2048 Ciphertext of ${x.a} (${x.raw_bytes} bytes raw, ${x.c1_digits} digits):</b><br>${esc(x.c1_full)}`;
  }

  if(S.last_scale){
    const x=S.last_scale;
    $('#scaleOut').innerHTML=`<div class="box ok">
      <div style="font-weight:700">Blind Scalar Multiply: <span class="ok-t">${x.k} &times; ${x.a} = ${x.decrypted}</span></div>
      <div class="note mono">C_scl = C1^${x.k} mod n&sup2; [${x.scale_us} &micro;s, 0 keys] &rarr; Decrypt [${x.dec_ms} ms] = <b>${x.decrypted}</b></div>
    </div>`;
  }

  if(S.last_tamper){
    const x=S.last_tamper;
    $('#tamperOut').innerHTML=`<div class="box bad">
      <div style="font-weight:700;color:var(--red);margin-bottom:4px">&#9888; PAILLIER TAMPER RESULT: SILENT CORRUPTION (NO ERROR RAISED!)</div>
      <div class="note">Original plaintext: <b>${x.a}</b></div>
      <div class="note mono">1. Naive tamper (C1 + ${x.delta}) &rarr; decrypts silently to garbage: ${esc(x.naive_decrypted)}</div>
      <div class="note mono">2. Malleable attack (C1 &times; (1 + ${x.delta}&middot;n) mod n&sup2;) &rarr; decrypts silently to <b class="no-t">${x.malleable_decrypted}</b> (expected ${x.malleable_expected})!</div>
      <div class="note" style="margin-top:6px;color:#bbf7d0"><b>Contrast with HSDA v2:</b> HSDA checks linear signature S + HMAC-SHA256 + sequence number and immediately <b>REJECTS</b> the tampered packet with Red LED + alarm.</div>
    </div>`;
  }

  $('#cmp').innerHTML=`<thead><tr><th>Metric</th><th>Paillier-2048 (Live Here)</th><th>HSDA v2 (ESP32 + Pi 4)</th><th>AES-128</th></tr></thead><tbody>
    <tr><td>Key Generation</td><td class="am-t">${S.keygen_ms} ms</td><td class="ok-t">&lt; 5 ms</td><td>&lt; 1 ms</td></tr>
    <tr><td>Encrypt (1 value)</td><td class="am-t">${S.avg_enc_ms!=null?S.avg_enc_ms+' ms':'-'} (Laptop CPU)</td><td class="ok-t">~0.2–0.5 ms (ESP32)</td><td>~0.05 ms</td></tr>
    <tr><td>Blind Add</td><td class="am-t">${S.avg_add_us!=null?S.avg_add_us+' µs':'-'} (Laptop CPU)</td><td class="ok-t">~2–8 µs (Pi 4)</td><td class="no-t">Not possible</td></tr>
    <tr><td>Decrypt</td><td class="am-t">${S.avg_dec_ms!=null?S.avg_dec_ms+' ms':'-'} (Laptop CPU)</td><td class="ok-t">~0.2–0.5 ms (ESP32)</td><td>~0.05 ms</td></tr>
    <tr><td>Ciphertext Size</td><td class="no-t">${S.raw_bytes} B (1,233 digits)</td><td class="ok-t">16 B (32&times; smaller)</td><td>16 B</td></tr>
    <tr><td>Runs on ESP32?</td><td class="no-t">Impractical</td><td class="ok-t">Yes (native)</td><td>Yes</td></tr>
    <tr><td>Tamper Detection</td><td class="no-t">None (malleable)</td><td class="ok-t">S + HMAC + seq</td><td>Needs GCM/MAC</td></tr>
  </tbody>`;

  $('#log').innerHTML=S.logs.slice().reverse().map(l=>`<div><span style="color:var(--mute)">${l.ts}</span> <span class="k-${l.kind}">[${l.kind}]</span> ${esc(l.text)}</div>`).join('');
}

async function refresh(){ render(await api('/api/state')); }
async function runBtn(btn, path, body){
  const old=btn.textContent; btn.disabled=true; btn.textContent='Computing...';
  try{ await api(path, body); await refresh(); } finally{ btn.disabled=false; btn.textContent=old; }
}

$('#bAdd').onclick=()=>runBtn($('#bAdd'),'/api/add',{a:+$('#inA').value,b:+$('#inB').value});
$('#bScale').onclick=()=>runBtn($('#bScale'),'/api/scale',{a:+$('#inA').value,k:+$('#inK').value});
$('#bTamper').onclick=()=>runBtn($('#bTamper'),'/api/tamper',{a:+$('#inA').value,delta:99});
$('#bKeygen').onclick=()=>runBtn($('#bKeygen'),'/api/keygen',{});

refresh();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, content_type, body):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, "application/json", json.dumps(obj))

    def _read_json(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n) if n > 0 else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def do_GET(self):
        if self.path == "/":
            self._send(200, "text/html; charset=utf-8", HTML)
        elif self.path == "/api/state":
            self._json(get_state())
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        d = self._read_json()
        if self.path == "/api/add":
            self._json(do_add(int(d.get("a", 72)), int(d.get("b", -15))))
        elif self.path == "/api/scale":
            self._json(do_scale(int(d.get("a", 72)), int(d.get("k", 2))))
        elif self.path == "/api/tamper":
            self._json(do_tamper(int(d.get("a", 72)), int(d.get("delta", 99))))
        elif self.path == "/api/keygen":
            init_keys(2048)
            self._json({"ok": True, "keygen_ms": PAILLIER.keygen_ms})
        else:
            self._json({"error": "not found"}, 404)


class ReuseServer(ThreadingHTTPServer):
    allow_reuse_address = True


def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "localhost"


def main():
    start_port = int(sys.argv[1]) if len(sys.argv) > 1 else 5050
    print("Initializing real 2048-bit Paillier keypair...")
    init_keys(2048)
    do_add(72, -15)  # pre-populate default demo result on startup
    srv = None
    port = start_port
    for p in range(start_port, start_port + 50):
        try:
            srv = ReuseServer(("0.0.0.0", p), Handler)
            port = p
            break
        except OSError:
            continue
    if srv is None:
        raise RuntimeError(f"No free port found in range {start_port}-{start_port + 49}")
    lan_ip = get_lan_ip()
    print(f"Paillier-2048 Live Comparison Dashboard running!")
    print(f"  Local browser : http://localhost:{port}")
    print(f"  Same Wi-Fi    : http://{lan_ip}:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
