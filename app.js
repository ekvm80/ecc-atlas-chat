/* ECC Atlas Chat - front-end
 * PIN gate -> Worker /unlock (PBKDF2 verify server-side, returns AES key + JWT)
 * fetch bundle.enc once, decrypt in memory, BM25 search locally,
 * ask via Worker /ask (Gemini keyword expansion + grounded streaming answer).
 */
"use strict";

const WORKER = window.ATLAS_WORKER_URL || "";
const AAD = "ecc-atlas-chat-v1";
let BUNDLE = null;      // {paths, chunks, bm25:{avgdl,p}}
let AUTH = null;        // {key:CryptoKey, token}
let BUSY = false;

const $ = (s) => document.querySelector(s);
const log = $("#log");

/* ---------------- PIN gate ---------------- */
const boxes = [...document.querySelectorAll(".pinbox")];
boxes[0].focus();
boxes.forEach((b, i) => {
  b.addEventListener("input", () => {
    b.value = b.value.replace(/\D/g, "").slice(0, 1);
    if (b.value && i < 3) boxes[i + 1].focus();
    if (boxes.every((x) => x.value)) tryUnlock();
  });
  b.addEventListener("keydown", (e) => {
    if (e.key === "Backspace" && !b.value && i > 0) boxes[i - 1].focus();
  });
});
$("#unlock").addEventListener("click", tryUnlock);

async function tryUnlock() {
  const pin = boxes.map((b) => b.value).join("");
  if (pin.length !== 4) return;
  $("#unlock").disabled = true;
  $("#gatemsg").textContent = "";
  try {
    const r = await fetch(WORKER + "/unlock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin }),
    });
    const j = await r.json();
    if (!r.ok) {
      failPin(j.error || `인증 실패 (${r.status})`);
      return;
    }
    // derive PBKDF2 key from PIN, unwrap the returned wrapped key
    const rawKey = await unwrapKey(pin, j.wrapped, j.nonce);
    AUTH = { key: rawKey, token: j.token };
    sessionStorage.setItem("atlas_token", j.token);
    await loadBundle();
    enterChat(j.meta || {});
  } catch (e) {
    console.error(e);
    failPin("연결 오류: " + e.message);
  } finally {
    $("#unlock").disabled = false;
  }
}

function failPin(msg) {
  $("#gatemsg").textContent = msg;
  boxes.forEach((b) => { b.classList.add("shake"); setTimeout(() => b.classList.remove("shake"), 400); });
  boxes.forEach((b) => (b.value = ""));
  boxes[0].focus();
}

async function derivePinKey(pin) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: new Uint8Array(32), iterations: 100000, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
  );
}

async function unwrapKey(pin, wrappedB64, nonceB64) {
  const kek = await derivePinKey(pin);
  const wrapped = Uint8Array.from(atob(wrappedB64), (c) => c.charCodeAt(0));
  const nonce = Uint8Array.from(atob(nonceB64), (c) => c.charCodeAt(0));
  const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(AAD) }, kek, wrapped);
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
}

/* ---------------- bundle load & decrypt ---------------- */
async function loadBundle() {
  $("#gatemsg").textContent = "";
  setStatus("지식 번들 다운로드 중…");
  const res = await fetch("bundle.enc");
  if (!res.ok) throw new Error("bundle download failed " + res.status);
  const buf = await res.arrayBuffer();
  setStatus("복호화 중…");
  const data = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(buf.slice(0, 12)), additionalData: new TextEncoder().encode(AAD) },
    AUTH.key, buf.slice(12)
  );
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([data]).stream().pipeThrough(ds);
  const text = await new Response(stream).text();
  BUNDLE = JSON.parse(text);
  buildDocIndex();
  setStatus("");
}

function enterChat(meta) {
  $("#gate").style.display = "none";
  $("#chatwrap").style.display = "block";
  // layers in meta are CHUNK counts per layer, not document counts — label them as such
  const layers = meta.layers
    ? Object.entries(meta.layers).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(" · ")
    : "";
  $("#meta").textContent =
    `${meta.docs || "?"}개 문서 · ${meta.chunks || "?"} 청크 · ${meta.built || ""} 빌드` +
    (layers ? `\n레이어별 검색 청크 수: ${layers}` : "");
  $("#hdrsub").textContent = "source-grounded Q&A";
  $("#q").focus();
}

/* ---------------- BM25 search (local) ---------------- */
const TOKRE = /[a-z0-9가-힣]+/g;
const tokenize = (t) => (t.toLowerCase().match(TOKRE) || []);
let POSTINGS = null;   // Map term -> [[docIdx, tf], ...]
let DOCLEN = null;
let AVGDL = 1;

function buildDocIndex() {
  AVGDL = BUNDLE.bm25.avgdl || 1;
  POSTINGS = new Map(Object.entries(BUNDLE.bm25.p));
  DOCLEN = new Array(BUNDLE.chunks.length);
  for (const [term, plist] of POSTINGS) {
    for (const [di, tf] of plist) DOCLEN[di] = (DOCLEN[di] || 0) + tf;
  }
  for (let i = 0; i < DOCLEN.length; i++) if (!DOCLEN[i]) DOCLEN[i] = AVGDL;
}

function bm25Search(queries, k = 8) {
  // queries: array of token arrays (original + keyword-expanded); scores summed
  const N = BUNDLE.chunks.length;
  const scores = new Float64Array(N);
  for (const qtoks of queries) {
    const seen = new Set(qtoks);
    for (const term of seen) {
      const plist = POSTINGS.get(term);
      if (!plist) continue;
      const idf = Math.log(1 + (N - plist.length + 0.5) / (plist.length + 0.5));
      for (const [di, tf] of plist) {
        const s = idf * (tf * 2.5) / (tf + 1.5 * (0.25 + 0.75 * DOCLEN[di] / AVGDL));
        scores[di] += s;
      }
    }
  }
  const idx = [];
  for (let i = 0; i < N; i++) if (scores[i] > 0) idx.push(i);
  idx.sort((a, b) => scores[b] - scores[a]);
  // diversity: max 3 chunks per source doc
  const perDoc = new Map();
  const out = [];
  for (const di of idx) {
    const p = BUNDLE.chunks[di][0];
    const c = perDoc.get(p) || 0;
    if (c >= 3) continue;
    perDoc.set(p, c + 1);
    out.push({ di, score: scores[di] });
    if (out.length >= k) break;
  }
  return out;
}

/* ---------------- ask flow ---------------- */
$("#send").addEventListener("click", ask);
$("#q").addEventListener("keydown", (e) => { if (e.key === "Enter" && !BUSY) ask(); });

async function ask() {
  if (BUSY || !BUNDLE) return;
  const q = $("#q").value.trim();
  if (!q) return;
  BUSY = true;
  $("#send").disabled = true;
  $("#q").value = "";

  addMsg("user", q);

  const aiMsg = addMsg("ai", "관련 문서 검색 및 답변 생성 중…");
  aiMsg.bubble.classList.add("thinking");

  try {
    setStatus("Gemini 키워드 확장 요청 중…");
    const kw = await expandKeywords(q);
    const hits = bm25Search(kw.queries, 8);
    if (!hits.length) {
      aiMsg.bubble.classList.remove("thinking");
      aiMsg.bubble.textContent = "아틀라스에서 관련 문서를 찾지 못했습니다. 다른 표현으로 질문해 보세요.";
      return;
    }
    const ctx = hits.map(({ di }) => {
      const [pi, layer, title, sec, txt] = BUNDLE.chunks[di];
      return `[${di}] (${layer}) ${title}${sec ? " — " + sec : ""}\n${txt}`;
    });
    const srcPaths = [...new Set(hits.map(({ di }) => BUNDLE.paths[BUNDLE.chunks[di][0]]))];

    setStatus("답변 생성 중…");
    aiMsg.bubble.classList.remove("thinking");
    aiMsg.bubble.textContent = "";

    const resp = await fetch(WORKER + "/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + AUTH.token },
      body: JSON.stringify({ q, ctx }),
    });
    if (!resp.ok) {
      let msg = `답변 생성 실패 (${resp.status})`;
      try { msg = (await resp.json()).error || msg; } catch {}
      throw new Error(msg);
    }
    await readStream(resp.body, (delta) => { aiMsg.bubble.textContent += delta; });

    const srcDiv = document.createElement("div");
    srcDiv.className = "srcs";
    srcDiv.innerHTML = "<b>출처</b> · " + srcPaths.map((p) =>
      `<a href="https://github.com/ekvm80/ecc-research-atlas/blob/main/${encodeURIComponent(p)}" target="_blank">${p}</a>`
    ).join("<br>");
    aiMsg.wrap.appendChild(srcDiv);
  } catch (e) {
    console.error(e);
    aiMsg.bubble.classList.remove("thinking");
    aiMsg.bubble.textContent = "오류: " + e.message;
  } finally {
    setStatus("");
    BUSY = false;
    $("#send").disabled = false;
    $("#q").focus();
  }
}

async function expandKeywords(q) {
  const r = await fetch(WORKER + "/expand", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + AUTH.token },
    body: JSON.stringify({ q }),
  });
  if (!r.ok) throw new Error("keyword expansion failed " + r.status);
  const j = await r.json();
  const queries = [tokenize(q)];
  for (const extra of j.keywords || []) queries.push(tokenize(extra));
  return { queries, keywords: j.keywords || [] };
}

function addMsg(role, text) {
  const wrap = document.createElement("div");
  wrap.className = "msg " + role;
  wrap.innerHTML = `<div class="who">${role === "user" ? "질문" : "Atlas"}</div><div class="bubble"></div>`;
  wrap.querySelector(".bubble").textContent = text;
  log.appendChild(wrap);
  window.scrollTo({ top: document.body.scrollHeight, behavior: "smooth" });
  return { wrap, bubble: wrap.querySelector(".bubble") };
}

async function readStream(body, onDelta) {
  const reader = body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (payload === "[DONE]") return;
      try { onDelta(JSON.parse(payload).d || ""); } catch {}
    }
  }
}

function setStatus(t) { $("#status").textContent = t; }
