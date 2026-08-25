/**
 * ECC Atlas Chat - Cloudflare Worker backend
 * Secrets (wrangler secret put):
 *   BUNDLE_KEY_B64   random AES-256 key (from secrets/bundle_key.b64)
 *   TOKEN_SECRET     random 32B b64 (from secrets/token_secret.b64)
 *   PIN_VERIFY       JSON {"salt":"<hex>","iters":20000,"hash":"<hex>"}
 *   GEMINI_API_KEY   Google AI Studio key
 * Vars (wrangler.toml):
 *   ALLOWED_ORIGIN   https://ekvm80.github.io
 *   GEMINI_MODEL     e.g. gemini-2.5-flash
 */

const AAD = "ecc-atlas-chat-v1";
const UNLOCK_WINDOW_MS = 60 * 60 * 1000;
const UNLOCK_MAX = 6;          // attempts per IP per hour
const ASK_DAILY = 25;          // questions per IP per day

// naive in-isolate rate limiting (resets on isolate recycle)
const rl = {
  unlock: new Map(), // ip -> [timestamps]
  ask: new Map(),    // ip -> {day, count}
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN,
      "Access-Control-Allow-Headers": "authorization,content-type",
      "Access-Control-Allow-Methods": "POST,OPTIONS",
    },
  });
}

function b64(bytes) { return btoa(String.fromCharCode(...new Uint8Array(bytes))); }
function unb64(s) { return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }

async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", unb64(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function makeToken(secret, ttlMs) {
  const exp = Date.now() + ttlMs;
  const nonce = crypto.getRandomValues(new Uint8Array(8));
  const payload = `${exp}.${b64(nonce)}`;
  const k = await hmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(payload));
  return `${payload}.${b64(sig)}`;
}

async function verifyToken(secret, token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return false;
  const k = await hmacKey(secret);
  const ok = await crypto.subtle.verify(
    "HMAC", k, unb64(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );
  if (!ok) return false;
  return parseInt(parts[0], 10) > Date.now();
}

async function deriveKekFromPin(pin) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: new Uint8Array(32), iterations: 100000, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]
  );
}

function hexToBytes(hexStr) {
  const clean = hexStr.length % 2 ? "0" + hexStr : hexStr;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function pbkdf2Hex(pin, saltHex, iters) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: hexToBytes(saltHex), iterations: iters, hash: "SHA-256" },
    base, 256
  );
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function gemini(model, apiKey, body, stream = false) {
  const method = stream ? "streamGenerateContent?alt=sse&key=" : "generateContent?key=";
  return fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:${method}${apiKey}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

// Workers AI fallback (runs inside Cloudflare's network, no geo restriction)
async function workersAI(env, sysPrompt, userText, stream = false) {
  const model = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
  const messages = [
    { role: "system", content: sysPrompt },
    { role: "user", content: userText },
  ];
  if (stream) {
    return env.AI.run(model, { messages, stream: true });
  }
  const r = await env.AI.run(model, { messages });
  return { response: r.response || "" };
}

export default {
  async fetch(request, env, ctx) {
    // make env/ctx reachable from helpers (json(), etc.)
    globalThis.env = env;
    globalThis.ctx = ctx;
    const url = new URL(request.url);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";

    if (request.method === "OPTIONS") return json({}, 204);

    /* ---------------- health ---------------- */
    if (url.pathname === "/health") return json({ ok: true });

    /* ---------------- POST /unlock ---------------- */
    if (url.pathname === "/unlock" && request.method === "POST") {
      const now = Date.now();
      const arr = (rl.unlock.get(ip) || []).filter((t) => now - t < UNLOCK_WINDOW_MS);
      if (arr.length >= UNLOCK_MAX) {
        return json({ error: "시도 횟수 초과. 1시간 후 다시 시도하세요." }, 429);
      }
      let pin = "";
      try { ({ pin } = await request.json()); } catch {}
      if (!/^\d{4}$/.test(String(pin))) return json({ error: "잘못된 요청" }, 400);

      const pv = JSON.parse(env.PIN_VERIFY);
      const hex = await pbkdf2Hex(pin, pv.salt, pv.iters);
      if (hex !== pv.hash) {
        arr.push(now);
        rl.unlock.set(ip, arr);
        return json({ error: "암호가 올바르지 않습니다." }, 401);
      }

      // wrap the bundle key under a KEK derived from the PIN (client repeats derivation)
      const kek = await deriveKekFromPin(pin);
      const rawKey = unb64(env.BUNDLE_KEY_B64);
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const wrapped = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(AAD) },
        kek, rawKey
      );
      const token = await makeToken(env.TOKEN_SECRET, 12 * 60 * 60 * 1000);
      let meta = {};
      try { if (env.PAGES_META_URL) { meta = await (await fetch(env.PAGES_META_URL)).json(); } } catch {}
      return json({ wrapped: b64(wrapped), nonce: b64(nonce), token, meta });
    }

    /* ---------------- auth gate for /expand & /ask ---------------- */
    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!(await verifyToken(env.TOKEN_SECRET, token))) {
      return json({ error: "인증 필요" }, 401);
    }

    /* ---------------- POST /expand ---------------- */
    if (url.pathname === "/expand" && request.method === "POST") {
      let q = "";
      try { ({ q } = await request.json()); } catch {}
      if (!q || String(q).length > 500) return json({ error: "bad q" }, 400);

      const prompt =
        "You are a search-query planner for a construction-materials research corpus " +
        "(ECC/SHCC/EGC engineered cementitious composites, written mostly in English).\n" +
        "Given the user question (any language, often Korean), output ONLY a JSON array of " +
        "5-10 English keyword strings (single words or short phrases) covering synonyms, " +
        "material names, test methods, and mechanisms useful for full-text BM25 retrieval.\n" +
        `Question: ${q}\nJSON array only:`;
      const r = await gemini(env.GEMINI_MODEL, env.GEMINI_API_KEY, {
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.2, maxOutputTokens: 1000, thinkingConfig: { thinkingBudget: 0 } },
      });
      let text = "";
      if (r.ok) {
        const j = await r.json();
        text = (j.candidates?.[0]?.content?.parts?.map((p) => p.text).join("") || "")
          .replace(/```json|```/g, "").trim();
      } else if (r.status === 400 || r.status === 403 || r.status === 404 || r.status === 429) {
        // geo-blocked, model unavailable, or quota exceeded -> Workers AI fallback
        try {
          const fb = await workersAI(env,
            "Output ONLY a compact single-line JSON array of 5-10 short English keyword strings. No prose, no markdown fences, no line breaks.",
            prompt);
          text = String(fb.response).replace(/```json|```/g, "").trim();
          console.log("expand fallback text:", text.slice(0, 200));
        } catch (e) { console.log("expand fallback error:", String(e.message).slice(0,120)); return json({ keywords: [] }); }
      } else {
        return json({ error: `gemini ${r.status}` }, 502);
      }
      let keywords = [];
      try { keywords = JSON.parse(text); } catch {
        const m = text.match(/\[[\s\S]*\]/);
        if (m) { try { keywords = JSON.parse(m[0]); } catch {} }
      }
      keywords = keywords.filter((x) => typeof x === "string").slice(0, 10);
      return json({ keywords });
    }

    /* ---------------- POST /ask (streaming) ---------------- */
    if (url.pathname === "/ask" && request.method === "POST") {
      const today = new Date().toISOString().slice(0, 10);
      const rec = rl.ask.get(ip);
      if (!rec || rec.day !== today) rl.ask.set(ip, { day: today, count: 0 });
      if (rl.ask.get(ip).count >= ASK_DAILY) {
        return json({ error: `질문 한도 초과 (IP당 하루 ${ASK_DAILY}회)` }, 429);
      }

      let q = "", pass = [];
      try { ({ q, ctx: pass } = await request.json()); } catch {}
      if (!q || !Array.isArray(pass) || !pass.length) return json({ error: "bad request" }, 400);
      if (pass.length > 12) pass = pass.slice(0, 12);
      const ctxText = pass.join("\n\n---\n\n");

      const sysPrompt =
`You are the ECC Research Atlas assistant. Answer STRICTLY from the numbered context passages below.
Rules:
- The context comes from a research knowledge atlas on Engineered Cementitious Composites (ECC/SHCC/EGC).
- Answer in the SAME LANGUAGE as the question (Korean question -> Korean answer).
- Ground every factual statement in the passages; cite as [n] where n is the passage number shown as [n] at its start.
- If the passages are insufficient, say so plainly and suggest what to look up. Never invent numbers or citations.
- Be concise and technical. Prefer bullet points for multi-part answers.`;

      const body = {
        systemInstruction: { parts: [{ text: sysPrompt }] },
        contents: [{ role: "user", parts: [{ text: `Question: ${q}\n\nContext passages:\n${ctxText}` }] }],
        generationConfig: { temperature: 0.3, maxOutputTokens: 2048, thinkingConfig: { thinkingBudget: 0 } },
      };
      const userText = `Question: ${q}\n\nContext passages:\n${ctxText}`;
      // Buffer the entire Gemini stream first. Gemini 3.x sometimes returns a
      // valid stream whose visible text is empty (thinking-only); buffering lets
      // us detect that and fall back to Workers AI instead of sending nothing.
      let textOut = "";
      let geminiErr = null;
      try {
        const gr = await gemini(env.GEMINI_MODEL, env.GEMINI_API_KEY, body, true);
        if (!gr.ok) {
          const t = await gr.text().catch(() => "");
          console.log("gemini http", gr.status, "body:", t.slice(0, 250));
          if (!(gr.status === 400 || gr.status === 403 || gr.status === 404 || gr.status === 429)) {
            return json({ error: `Gemini 오류 (${gr.status}): ${t.slice(0, 200)}` }, 502);
          }
          throw new Error(`gemini ${gr.status}`);
        }
        const reader = gr.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        let gotText = false;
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
            if (payload === "[DONE]") continue;
            try {
              const j = JSON.parse(payload);
              const delta = j.candidates?.[0]?.content?.parts?.map((p) => p.text || "").join("") || "";
              if (delta) { textOut += delta; gotText = true; }
            } catch {}
          }
        }
        if (!gotText) { console.log("gemini empty stream -> fallback"); throw new Error("gemini empty stream"); }
      } catch (e) {
        console.log("gemini path failed:", String(e.message).slice(0, 120), "-> workersai fallback");
        geminiErr = e;
        textOut = "";
      }

      rl.ask.get(ip).count++;

      const { readable, writable } = new TransformStream();
      const writer = writable.getWriter();
      const enc = new TextEncoder();
      ctx.waitUntil((async () => {
        try {
          if (textOut) {
            // Gemini succeeded: emit buffered text
            await writer.write(enc.encode(`data:${JSON.stringify({ d: textOut })}\n\n`));
          } else {
            // Gemini failed/empty: Workers AI fallback, non-streaming (deterministic)
            console.log("calling workersai fallback (non-stream)");
            const fb = await workersAI(env, sysPrompt, userText, false);
            const txt = String(fb.response || "").trim();
            console.log("workersai fallback returned", txt.length, "chars");
            if (txt) await writer.write(enc.encode(`data:${JSON.stringify({ d: txt })}\n\n`));
            else await writer.write(enc.encode(`data:${JSON.stringify({ d: "죄송합니다. 일시적인 LLM 오류입니다. 잠시 후 다시 시도하세요." })}\n\n`));
          }
          await writer.write(enc.encode("data:[DONE]\n\n"));
        } catch (e) {
          console.log("ask stream error:", String(e.message).slice(0, 150));
          try { await writer.write(enc.encode(`data:${JSON.stringify({ d: `\n[스트림 오류: ${e.message}]` })}\n\n`)); await writer.write(enc.encode("data:[DONE]\n\n")); } catch {}
        } finally {
          try { await writer.close(); } catch {}
        }
      })());
      return new Response(readable, {
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-store",
          "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN,
        },
      });
    }

    return json({ error: "not found" }, 404);
  },
};
