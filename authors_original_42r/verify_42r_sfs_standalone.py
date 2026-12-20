#!/usr/bin/env python3
"""
Standalone from-scratch FIPS-180-4 42-round SHA-256 Semi-Free-Start (SFS)
collision verifier. Zero external dependencies (pure Python 3 stdlib).
"""
import json, sys
from pathlib import Path

M32 = 0xFFFFFFFF
K42 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b,
]

def rotr(x, n): return ((x >> n) | (x << (32 - n))) & M32
def S0(x): return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
def S1(x): return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
def s0(x): return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
def s1(x): return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
def Ch(e, f, g): return (e & f) ^ ((~e & M32) & g)
def Maj(a, b, c): return (a & b) | (c & (a | b))

def sha256_compress_42(cv_words, m_words):
    W = list(m_words)
    for t in range(16, 42):
        W.append((s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16]) & M32)
    a, b, c, d, e, f, g, h = cv_words
    states = [(a, b, c, d, e, f, g, h)]
    for r in range(42):
        t1 = (h + S1(e) + Ch(e, f, g) + K42[r] + W[r]) & M32
        t2 = (S0(a) + Maj(a, b, c)) & M32
        h, g, f, e = g, f, e, (d + t1) & M32
        d, c, b, a = c, b, a, (t1 + t2) & M32
        states.append((a, b, c, d, e, f, g, h))
    out = [(cv_words[i] + states[42][i]) & M32 for i in range(8)]
    return out, W, states

def hex_to_words(h, n):
    h = h.strip().lower()
    assert len(h) == n * 8, f"Expected {n*8} hex chars, got {len(h)}"
    return [int(h[i*8:(i+1)*8], 16) for i in range(n)]

def words_to_hex(w):
    return "".join(f"{x:08x}" for x in w)

def verify_pair(cv_hex, m1_hex, m2_hex):
    cv = hex_to_words(cv_hex, 8)
    m1 = hex_to_words(m1_hex, 16)
    m2 = hex_to_words(m2_hex, 16)
    assert m1 != m2, "FAIL: M1 == M2!"
    h1, W1, st1 = sha256_compress_42(cv, m1)
    h2, W2, st2 = sha256_compress_42(cv, m2)
    assert h1 == h2, f"FAIL: H1 != H2 ({words_to_hex(h1)} vs {words_to_hex(h2)})"
    act_w = [t for t in range(42) if W1[t] != W2[t]]
    rejoin_r = next(r for r in range(1, 43) if all(st1[k] == st2[k] for k in range(r, 43)))
    print("=========================================================================")
    print("  PASS: INDEPENDENT PURE-PYTHON FIPS-180-4 42-ROUND SHA-256 SFS COLLISION")
    print("=========================================================================")
    print(f"  CV        : {words_to_hex(cv)}")
    print(f"  M1        : {words_to_hex(m1)}")
    print(f"  M2        : {words_to_hex(m2)}")
    print(f"  H1 == H2  : {words_to_hex(h1)}")
    print(f"  Active W  : {len(act_w)} words -> {act_w}")
    print(f"  Rejoin r  : {rejoin_r} (state equal across r={rejoin_r}..42!)")
    print(f"  Quiet tail: W[{act_w[-1]+1}..41] = 0 ({41 - act_w[-1]} quiet final rounds)")
    print("=========================================================================")
    return {
        "rounds": 42, "cv_hex": words_to_hex(cv), "m1_hex": words_to_hex(m1),
        "m2_hex": words_to_hex(m2), "digest_hex": words_to_hex(h1),
        "active_words": act_w, "rejoin_round": rejoin_r,
        "quiet_final_rounds": 41 - act_w[-1],
    }

if __name__ == "__main__":
    p = Path(sys.argv[1])
    if p.suffix == ".json":
        d = json.loads(p.read_text())
        verify_pair(d["cv_hex"], d["m1_hex"], d["m2_hex"])
    else:
        kv = {}
        for line in p.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2: kv[parts[0]] = parts[1]
        verify_pair(kv["CV"], kv["M1"], kv["M2"])
