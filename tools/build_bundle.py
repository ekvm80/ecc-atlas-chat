#!/usr/bin/env python3
"""
ECC Atlas Chat - bundle builder (v2, BM25-only)
Reads evidence layers of the ECC Research Atlas vault, chunks markdown,
builds a BM25 full-text search bundle, gzips and AES-GCM encrypts it.

Cross-language retrieval (KR question -> EN corpus) is handled at query time
via Gemini keyword expansion in the Worker, so no vectors are stored.

Outputs:
  site/bundle.enc        encrypted bundle (committed & published)
  site/bundle_meta.json  public metadata (counts, date, no content)
  secrets/bundle_key.b64 random AES-256 key (NEVER committed; Worker secret)
  secrets/pin_verify.json PBKDF2 hash of the PIN (Worker secret)
"""
import base64
import glob
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT_DEFAULT = "/Users/bylee/Documents/Research_Knowledge/ECC_Research_Atlas"
OUT_DIR_DEFAULT = "/Users/bylee/Documents/Research_Knowledge/ECC_Atlas_Chat/site"
SECRETS_DIR_DEFAULT = "/Users/bylee/Documents/Research_Knowledge/ECC_Atlas_Chat/secrets"

INCLUDE = [
    ("00_sources/*/source_notes/*.md", "source_note"),
    ("00_sources/*/*/source_notes/*.md", "source_note"),
    ("00_sources/*/paper_cards/*.md", "paper_card"),
    ("00_sources/*/*/paper_cards/*.md", "paper_card"),
    ("02_concepts/**/*.md", "concept"),
    ("03_papers/**/*.md", "paper"),
    ("04_material_systems/**/*.md", "material_system"),
    ("05_experiments/**/*.md", "experiment"),
    ("06_lab_position/**/*.md", "lab_position"),
    ("10_knowledge_outputs/**/*.md", "knowledge_output"),
]
EXCLUDE_SUBSTR = ("/originals/", "/full_text/", "/extracted_text", "/archive")

TARGET_CHUNK = 750
HARD_CHUNK = 1300


def split_frontmatter(text):
    if not text.startswith("---"):
        return None, text
    m = re.match(r"^---\n(.*?)\n---\n?", text, re.S)
    if not m:
        return None, text
    meta = {}
    for line in m.group(1).splitlines():
        mm = re.match(r"^([A-Za-z_][\w]*):\s*(.*)$", line)
        if mm:
            meta[mm.group(1)] = mm.group(2).strip().strip('"').strip("'")
    return meta, text[m.end():]


def clean_body(body):
    body = re.sub(r"\[\[([^\]|]*)(\|[^\]]*)?\]\]", r"\1", body)
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    body = re.sub(r"\{:[^}]*\}", "", body)
    return body


def parse_sections(body):
    out, stack, cur, cur_sec = [], [], [], ""

    def flush():
        txt = "\n".join(cur).strip()
        if txt:
            out.append((cur_sec, txt))
        cur.clear()

    for line in body.splitlines():
        hm = re.match(r"^(#{1,6})\s+(.*)$", line)
        if hm:
            flush()
            lvl = len(hm.group(1))
            while stack and stack[-1][0] >= lvl:
                stack.pop()
            stack.append((lvl, hm.group(2).strip()))
            cur_sec = " > ".join(t for _, t in stack)
        else:
            cur.append(line)
    flush()
    return out


TOKEN_RE = re.compile(r"[a-z0-9가-힣]+")

def tokenize(text):
    return TOKEN_RE.findall(text.lower())


def main():
    vault = sys.argv[1] if len(sys.argv) > 1 else ROOT_DEFAULT
    out_dir = sys.argv[2] if len(sys.argv) > 2 else OUT_DIR_DEFAULT
    sec_dir = sys.argv[3] if len(sys.argv) > 3 else SECRETS_DIR_DEFAULT
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(sec_dir, exist_ok=True)
    t0 = time.time()

    files = {}
    for pattern, label in INCLUDE:
        for f in glob.glob(os.path.join(vault, pattern), recursive=True):
            if any(s in f.replace("\\", "/") for s in EXCLUDE_SUBSTR):
                continue
            rel = os.path.relpath(f, vault)
            files.setdefault(rel, {"abs": f, "layer": label})
    print(f"files collected: {len(files)}")
    if not files:
        sys.exit("no files matched")

    paths = sorted(files.keys())
    chunks = []
    for pi, rel in enumerate(paths):
        info = files[rel]
        try:
            raw = open(info["abs"], encoding="utf-8-sig").read()
        except Exception as e:
            print(f"  !! read fail {rel}: {e}")
            continue
        meta, body = split_frontmatter(raw)
        body = clean_body(body)
        title = ""
        if meta and meta.get("title"):
            title = meta["title"]
        else:
            m = re.search(r"^#\s+(.+)$", body, re.M)
            if m:
                title = m.group(1).strip()
        secs = parse_sections(body)
        paras = []
        for sec, txt in secs:
            for para in re.split(r"\n\s*\n", txt):
                para = para.strip()
                if para and not para.startswith("|"):
                    paras.append((sec, para))
        merged, buf_txt, buf_secs = [], "", []
        for sec, para in paras:
            if buf_txt and len(buf_txt) + len(para) > TARGET_CHUNK:
                merged.append((" > ".join(dict.fromkeys(buf_secs)), buf_txt))
                buf_txt, buf_secs = "", []
            buf_txt += ("\n\n" if buf_txt else "") + para
            if sec and sec not in buf_secs:
                buf_secs.append(sec)
            if len(buf_txt) >= HARD_CHUNK:
                merged.append((" > ".join(dict.fromkeys(buf_secs)), buf_txt))
                buf_txt, buf_secs = "", []
        if buf_txt:
            merged.append((" > ".join(dict.fromkeys(buf_secs)), buf_txt))

        n_here = 0
        for sec, txt in merged:
            txt = txt.strip()
            if len(txt) < 60 or not re.search(r"[가-힣a-zA-Z]{3}", txt):
                continue
            chunks.append({"pi": pi, "t": title[:160],
                           "s": (sec or "")[:220], "x": txt,
                           "l": info["layer"]})
            n_here += 1
    print(f"chunks: {len(chunks)}")

    # ---- BM25 index (title tokens counted twice for field boost)
    doc_tokens = [tokenize(c["x"]) + tokenize(c["t"]) * 2 for c in chunks]
    N = len(chunks)
    avgdl = sum(len(d) for d in doc_tokens) / max(N, 1)
    postings = defaultdict(list)
    for di, toks in enumerate(doc_tokens):
        for term, tf in Counter(toks).items():
            postings[term].append([di, tf])
    print(f"vocab: {len(postings)}, avgdl: {avgdl:.1f}")

    bundle = {
        "v": 2,
        "built": time.strftime("%Y-%m-%d"),
        "paths": paths,
        "chunks": [[c["pi"], c["l"], c["t"], c["s"], c["x"]] for c in chunks],
        "bm25": {"avgdl": round(avgdl, 2),
                 "p": {k: v for k, v in sorted(postings.items())}},
    }
    payload = json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode()
    import gzip as _gz
    comp = _gz.compress(payload, 9)
    print(f"bundle json {len(payload)/1e6:.1f} MB -> gzip {len(comp)/1e6:.2f} MB")

    aes_key = os.urandom(32)
    nonce = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(nonce, comp, b"ecc-atlas-chat-v1")
    enc_file = nonce + ct
    with open(os.path.join(out_dir, "bundle.enc"), "wb") as f:
        f.write(enc_file)
    with open(os.path.join(sec_dir, "bundle_key.b64"), "w") as f:
        f.write(base64.b64encode(aes_key).decode())

    # ---- PIN (reuse existing unless REGEN_PIN=1)
    pin_file = os.path.join(sec_dir, "pin.txt")
    if os.path.exists(pin_file) and os.environ.get("REGEN_PIN") != "1":
        pin = open(pin_file).read().strip()
        print("using existing PIN")
    else:
        import random
        pin = f"{random.randint(0, 9999):04d}"
        open(pin_file, "w").write(pin)
    pb_salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), pb_salt, 20000)
    with open(os.path.join(sec_dir, "pin_verify.json"), "w") as f:
        json.dump({"salt": pb_salt.hex(), "iters": 20000, "hash": dk.hex()}, f)

    token_secret = os.urandom(32)
    with open(os.path.join(sec_dir, "token_secret.b64"), "w") as f:
        f.write(base64.b64encode(token_secret).decode())

    meta_pub = {"v": 2, "built": bundle["built"], "chunks": N,
                "docs": len(paths), "bytes": len(enc_file),
                "layers": dict(Counter(c["l"] for c in chunks))}
    with open(os.path.join(out_dir, "bundle_meta.json"), "w") as f:
        json.dump(meta_pub, f, ensure_ascii=False, indent=2)

    print(json.dumps(meta_pub, ensure_ascii=False, indent=2))
    print(f"DONE in {time.time()-t0:.0f}s | PIN: {pin}")


if __name__ == "__main__":
    main()
