#!/usr/bin/env python3
"""Local end-to-end test mirroring worker.js + app.js logic.
Verifies: PBKDF2 pin verify, KEK unwrap round-trip, bundle AES-GCM decrypt,
gzip inflate, BM25 search sanity (KR query via EN keywords), chunk shape."""
import base64, gzip, hashlib, json, sys

sys.path.insert(0, ".")
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
SEC = "secrets"
SITE = "."

pin = open(f"{SEC}/pin.txt").read().strip()
key = base64.b64decode(open(f"{SEC}/bundle_key.b64").read())
pv = json.load(open(f"{SEC}/pin_verify.json"))
tok_sec_b64 = open(f"{SEC}/token_secret.b64").read()

# 1. pin verify hash matches stored
dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(pv["salt"]), pv["iters"])
assert dk.hex() == pv["hash"], "PIN verify mismatch"
print(f"[1] PIN verify OK (pin={pin}, iters={pv['iters']})")

# 2. wrong pin must NOT match
bad = hashlib.pbkdf2_hmac("sha256", b"0000", bytes.fromhex(pv["salt"]), pv["iters"])
assert bad.hex() != pv["hash"], "wrong-pin unexpectedly matched"
assert pin != "0000"
print("[1b] wrong-PIN rejection OK")

# 3. bundle decrypt (nonce||ct, AAD)
enc = open(f"{SITE}/bundle.enc", "rb").read()
nonce, ct = enc[:12], enc[12:]
comp = AESGCM(key).decrypt(nonce, ct, b"ecc-atlas-chat-v1")
payload = json.loads(gzip.decompress(comp))
print(f"[2] bundle decrypt+inflate OK: chunks={len(payload['chunks'])}, docs={len(payload['paths'])}")

# 4. tamper check: flip one byte -> must fail
tampered = bytearray(enc); tampered[100] ^= 0xFF
try:
    AESGCM(key).decrypt(tampered[:12], tampered[12:], b"ecc-atlas-chat-v1")
    print("[2b] TAMPER CHECK FAILED - decrypt should have raised"); sys.exit(1)
except Exception:
    print("[2b] tamper rejection OK")

# 5. BM25 sanity with EN keywords (simulating Gemini expansion for a KR question)
import re
from collections import Counter, defaultdict
TOKRE = re.compile(r"[a-z0-9가-힣]+")
def toks(t): return TOKRE.findall(t.lower())

chunks = payload["chunks"]
doc_tokens = [toks(c[4]) + toks(c[2]) * 2 for c in chunks]
N = len(chunks)
avgdl = sum(map(len, doc_tokens)) / N
df = defaultdict(int)
for tl in doc_tokens:
    for t in set(tl): df[t] += 1

def bm25(qtoks, k=8):
    sc = defaultdict(float)
    for term in set(qtoks):
        n = df.get(term, 0)
        if not n: continue
        idf = __import__("math").log(1 + (N - n + 0.5) / (n + 0.5))
        for di, tl in enumerate(doc_tokens):
            tf = tl.count(term)
            if tf:
                sc[di] += idf * tf * 2.5 / (tf + 1.5 * (0.25 + 0.75 * len(tl) / avgdl))
    return sorted(sc.items(), key=lambda x: -x[1])[:k]

queries = [toks("ECC의 자기치유 메커니즘"), toks("self-healing crack width mineral SAP autogenous healing ECC")]
merged_sc = defaultdict(float)
for q in queries:
    for di, s in bm25(q): merged_sc[di] += s
top = sorted(merged_sc.items(), key=lambda x: -x[1])[:8]
per_doc = defaultdict(int); picked = []
for di, s in top:
    p = chunks[di][0]
    if per_doc[p] >= 3: continue
    per_doc[p] += 1; picked.append((di, s))
print("[3] BM25 top hits for 'ECC의 자기치유 메커니즘':")
for di, s in picked:
    pi, layer, title, sec, txt = chunks[di]
    print(f"    {s:6.2f} | {layer:12s} | {title[:60]}")
    assert txt and len(txt) > 60

# 6. context block shape the UI will build
pi, layer, title, sec, txt = chunks[picked[0][0]]
ctx_entry = f"[{picked[0][0]}] ({layer}) {title} — {sec}\n{txt}"
print(f"[4] ctx entry sample ({len(ctx_entry)} chars): {ctx_entry[:150]}...")
print("ALL LOCAL TESTS PASSED")
