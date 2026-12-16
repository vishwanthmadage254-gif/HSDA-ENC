#!/usr/bin/env python3
"""
paillier_demo.py - Live 2048-bit Paillier Homomorphic Encryption comparison demo.
Zero external dependencies (uses Python stdlib only) so it works offline on any hotspot.

Run on the secondary Ubuntu laptop (via SSH or directly):
    python3 paillier_demo.py            # interactive live demo (2048-bit)
    python3 paillier_demo.py --quick    # single non-interactive benchmark + demo run
"""
import math
import secrets
import sys
import time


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
    # write n - 1 = d * 2^s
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


# ------------------------------------------------------------------ Paillier cryptosystem
class Paillier:
    """Standard Paillier additive homomorphic cryptosystem with g = n + 1."""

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
        self.keygen_ms = (time.perf_counter() - t0) * 1e3

    def _L(self, u):
        return (u - 1) // self.n

    def encrypt(self, m):
        t0 = time.perf_counter()
        m_mod = m % self.n
        while True:
            r = secrets.randbelow(self.n - 2) + 2
            if math.gcd(r, self.n) == 1:
                break
        # g = n + 1  =>  g^m mod n^2 = (1 + m*n) mod n^2
        c = ((1 + m_mod * self.n) * pow(r, self.n, self.n2)) % self.n2
        dt_ms = (time.perf_counter() - t0) * 1e3
        return c, dt_ms

    def blind_add(self, c1, c2):
        t0 = time.perf_counter()
        c_sum = (c1 * c2) % self.n2
        dt_us = (time.perf_counter() - t0) * 1e6
        return c_sum, dt_us

    def blind_scale(self, c, k):
        t0 = time.perf_counter()
        if k < 0:
            c = pow(c, -1, self.n2)
            k = -k
        c_scl = pow(c, k, self.n2)
        dt_us = (time.perf_counter() - t0) * 1e6
        return c_scl, dt_us

    def decrypt(self, c):
        t0 = time.perf_counter()
        u = pow(c, self.lam, self.n2)
        m = (self._L(u) * self.mu) % self.n
        if m > self.half_n:
            m -= self.n
        dt_ms = (time.perf_counter() - t0) * 1e3
        return m, dt_ms


# ------------------------------------------------------------------ formatting helpers
def banner(title):
    print("\n" + "=" * 74)
    print("  " + title)
    print("=" * 74)


def short_num(c, edge=26):
    s = str(c)
    if len(s) <= edge * 2 + 10:
        return s
    return f"{s[:edge]}...({len(s)} digits total)...{s[-edge:]}"


def run_demo_round(paillier, a, b, k=2, show_full=False):
    banner(f"LIVE PAILLIER-{paillier.bits} BLIND HOMOMORPHIC COMPUTATION: {a} + ({b})")

    c1, enc1_ms = paillier.encrypt(a)
    c2, enc2_ms = paillier.encrypt(b)
    raw_bytes = (paillier.n2.bit_length() + 7) // 8
    digits = len(str(c1))

    print(f"[1] Encrypt({a})  -> {enc1_ms:.2f} ms | {raw_bytes} bytes raw ({digits} decimal digits)")
    print(f"    C1 = {c1 if show_full else short_num(c1)}")
    print(f"[2] Encrypt({b}) -> {enc2_ms:.2f} ms | {raw_bytes} bytes raw ({len(str(c2))} decimal digits)")
    print(f"    C2 = {c2 if show_full else short_num(c2)}")

    # Blind addition (no private key used!)
    c_sum, add_us = paillier.blind_add(c1, c2)
    dec_sum, dec_ms = paillier.decrypt(c_sum)
    print(f"\n[3] Blind Homomorphic Add: C_sum = (C1 * C2) mod n^2  [ZERO KEYS USED]")
    print(f"    Time     : {add_us:.2f} us")
    print(f"    Decrypt  : {dec_sum}  (expected {a + b})  | decrypt time: {dec_ms:.2f} ms  -> {'OK' if dec_sum == a + b else 'FAIL'}")

    # Blind scalar multiplication
    c_scl, scl_us = paillier.blind_scale(c1, k)
    dec_scl, dec_scl_ms = paillier.decrypt(c_scl)
    print(f"\n[4] Blind Scalar Multiply: C_scl = (C1^{k}) mod n^2   [ZERO KEYS USED]")
    print(f"    Time     : {scl_us:.2f} us")
    print(f"    Decrypt  : {dec_scl}  (expected {a * k})  | decrypt time: {dec_scl_ms:.2f} ms  -> {'OK' if dec_scl == a * k else 'FAIL'}")

    # Malleability / Tamper contrast
    banner("TAMPER / MALLEABILITY CONTRAST (Paillier has NO built-in integrity check)")
    # Attacker blindly adds +99 in plaintext domain by multiplying by E(99) or simply alters ciphertext
    c_tampered_blind = (c1 + 99) % paillier.n2
    dec_t1, _ = paillier.decrypt(c_tampered_blind)
    # Malleable attack: multiply by (1 + 99*n) mod n^2 without any key (only public key n!)
    c_tampered_malleable = (c1 * (1 + 99 * paillier.n)) % paillier.n2
    dec_t2, _ = paillier.decrypt(c_tampered_malleable)
    print(f"  Original plaintext          : {a}")
    print(f"  Naive tamper (C1 + 99)      : decrypts silently to garbage -> {short_num(dec_t1, 16)}")
    print(f"  Malleable tamper (+99*n)    : decrypts silently to {dec_t2} (expected {a}!) -> NO ERROR RAISED!")
    print("  --> Compare with HSDA: HSDA checks signature S (and v2 HMAC+seq) and REJECTS tampered packets.")

    # Side-by-side summary table
    banner("LIVE COMPARISON: PAILLIER-2048 (Ubuntu CPU) vs HSDA (ESP32 + Pi 4)")
    avg_enc = (enc1_ms + enc2_ms) / 2.0
    print(f"  {'Metric':<30} {'Paillier-2048 (LIVE here)':<28} {'HSDA v2 (ESP32 + Pi 4)'}")
    print("  " + "-" * 72)
    print(f"  {'Key Generation':<30} {paillier.keygen_ms:>8.1f} ms (2048-bit)       < 5 ms (8x8 matrix mod 65537)")
    print(f"  {'Encrypt Time (1 value)':<30} {avg_enc:>8.2f} ms (Ubuntu x86)       ~0.2 - 0.5 ms (ESP32 MCU)")
    print(f"  {'Blind Add Time':<30} {add_us:>8.2f} us (Ubuntu x86)       ~2 - 8 us (Raspberry Pi 4)")
    print(f"  {'Decrypt Time':<30} {dec_ms:>8.2f} ms (Ubuntu x86)       ~0.2 - 0.5 ms (ESP32 MCU)")
    print(f"  {'Ciphertext Size (raw)':<30} {raw_bytes:>8d} B  ({digits} digits)    16 B (8 small ints, 32x smaller)")
    print(f"  {'Runs on ESP32 MCU?':<30} {'Impractical (4096-bit math)':<28} Yes (36-48 integer MACs)")
    print(f"  {'Built-in Tamper Detection':<30} {'No (malleable, silent fail)':<28} Yes (S + v2 HMAC + seq)")
    print("=" * 74)


def main():
    quick = "--quick" in sys.argv
    banner("INITIALIZING REAL 2048-BIT PAILLIER CRYPTOSYSTEM (Secondary Comparison Node)")
    print("Generating two 1024-bit prime numbers (n = p*q = 2048-bit, n^2 = 4096-bit)...")
    paillier = Paillier(bits=2048)
    print(f"Ready! Keygen completed in {paillier.keygen_ms:.1f} ms (n has {len(str(paillier.n))} digits).")

    # Default demo matching HSDA's 72 + (-15) = 57
    run_demo_round(paillier, 72, -15, k=2, show_full=False)

    if quick:
        return

    while True:
        print("\nOptions:")
        print("  [1] Run custom numbers (e.g. professor's choice: a + b)")
        print("  [2] Show FULL 1,234-digit Paillier ciphertext for 72")
        print("  [3] Re-run default 72 + (-15) = 57")
        print("  [q] Quit")
        try:
            ch = input("Select> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if ch == "q":
            break
        elif ch == "1":
            try:
                a = int(input("  Enter first integer  (a): ").strip())
                b = int(input("  Enter second integer (b): ").strip())
                k = int(input("  Enter scalar k  [def 2] : ").strip() or "2")
                run_demo_round(paillier, a, b, k=k, show_full=False)
            except ValueError:
                print("  Please enter valid integers.")
        elif ch == "2":
            c, dt = paillier.encrypt(72)
            print(f"\nFull Paillier-2048 ciphertext of 72 ({dt:.2f} ms, {len(str(c))} digits, 512 bytes raw):\n")
            print(c)
            print("\nCompare with HSDA v2 ciphertext: 8 integers like [41821, 9032, 55104, 1829, 60211, 7741, 31902, 48812] (16 bytes raw)")
        elif ch == "3":
            run_demo_round(paillier, 72, -15, k=2, show_full=False)


if __name__ == "__main__":
    main()
