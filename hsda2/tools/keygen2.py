# keygen2.py - generate HSDA keys for the two tokens (run once on a PC, never on the Pi).
#   python keygen2.py            -> keys_A.json, keys_B.json  (copy each to its ESP32 as keys.json)
# Each direction (A->B, B->A) has its own independent key set, so a token can only read traffic
# addressed to it. Both schemes are included so the demo can switch between them:
#   v1: square E (6x6), D = E^-1                      (baseline, as in the original project)
#   v2: random invertible M (8x8); A = M[:6], F = M[6:], D = (M^-1)[:, :6]   =>  A.D = I6, F.D = 0
#       encrypt C = Q.A + t.F (t random)  ->  decrypt Q = C.D, ciphertext has 8 slots
import json
import os
import random
import sys

P = 65537
rng = random.SystemRandom()


def matmul(A, B):
    return [[sum(a * b for a, b in zip(r, c)) % P for c in zip(*B)] for r in A]


def inverse(M):
    n = len(M)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(M)]
    for c in range(n):
        piv = next((r for r in range(c, n) if aug[r][c] % P), None)
        if piv is None:
            return None
        aug[c], aug[piv] = aug[piv], aug[c]
        iv = pow(aug[c][c], -1, P)
        aug[c] = [x * iv % P for x in aug[c]]
        for r in range(n):
            if r != c and aug[r][c]:
                f = aug[r][c]
                aug[r] = [(x - f * y) % P for x, y in zip(aug[r], aug[c])]
    return [row[n:] for row in aug]


def rand_invertible(n):
    while True:
        M = [[rng.randrange(1, P) for _ in range(n)] for _ in range(n)]
        N = inverse(M)
        if N is not None:
            return M, N


def direction():
    E, D1 = rand_invertible(6)
    M, N = rand_invertible(8)
    A, F = M[:6], M[6:]
    D2 = [row[:6] for row in N]
    ident6 = [[int(i == j) for j in range(6)] for i in range(6)]
    assert matmul(E, D1) == ident6 and matmul(A, D2) == ident6
    assert all(v == 0 for row in matmul(F, D2) for v in row)
    mac = "".join("%02x" % rng.randrange(256) for _ in range(16))
    return ({"v1": {"E": E}, "v2": {"A": A, "F": F}, "mac": mac},
            {"v1": {"D": D1}, "v2": {"D": D2}, "mac": mac})


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    ab_tx, ab_rx = direction()   # A -> B
    ba_tx, ba_rx = direction()   # B -> A
    files = {"keys_A.json": {"node": "A", "peer": "B", "p": P, "tx": ab_tx, "rx": ba_rx},
             "keys_B.json": {"node": "B", "peer": "A", "p": P, "tx": ba_tx, "rx": ab_rx}}
    for name, data in files.items():
        with open(os.path.join(out, name), "w") as f:
            json.dump(data, f, separators=(",", ":"))
        print("wrote", name)
    print("Copy keys_A.json -> ESP32 'A' as keys.json, keys_B.json -> ESP32 'B' as keys.json.")
    print("NEVER copy these files to the Raspberry Pi.")


if __name__ == "__main__":
    main()
