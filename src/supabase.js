// Talks to the CleanByte server (Supabase) through exactly three functions, with the scanner's token:
//   scanner_keys(token)        -> company id, scanner id, newest public keys, the sealed scanner map, part hashes
//   scanner_map_parts(token, from) -> the sealed archived-id parts, a page at a time (0033)
//   scanner_put(token, items)  -> {ok: true, saved} | {ok: false, code, error, hint} (HTTP 200 either way)
//   scanner_usage(token, bytes, sources) -> {ok: true} | {ok: false, error}: the data size for billing (numbers only)
// Only locked items are ever sent (see scan.js). Calls are retried on "too many calls" (PT429) and on network or
// server hiccups, with growing waits, and paced to at most 55 calls per 10 minutes. A wrong or revoked token (PT401)
// stops the run at once.
"use strict";
const { serverError } = require("./errors");

const LIMITS = { maxBytes: 5000000, maxItems: 200, maxItemBlob: 2000000 };

// Split items into calls of at most maxItems items and maxBytes bytes (JSON text). Order is kept.
function batches(items, limits) {
  const lim = Object.assign({}, LIMITS, limits || {}), out = [];
  let cur = [], size = 2;
  for (const it of items) {
    const n = Buffer.byteLength(JSON.stringify(it)) + 1;
    if (cur.length && (cur.length >= lim.maxItems || size + n > lim.maxBytes)) { out.push(cur); cur = []; size = 2; }
    cur.push(it); size += n;
  }
  if (cur.length) out.push(cur);
  return out;
}

function createSupabase(opts) {
  const url = String(opts.url || "").replace(/\/+$/, "");
  const doFetch = opts.fetch || globalThis.fetch;
  const sleep = opts.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const log = opts.log || (() => {});
  const tries = opts.tries || 6, baseWait = opts.baseWait || 2000;
  const now = opts.now || Date.now, WINDOW = 10 * 60 * 1000, MAX_CALLS = opts.maxCalls || 55;
  let calls = [];   // times of recent calls (this run and earlier runs, see setHistory)

  // The server allows 60 calls per 10 minutes per scanner (failed calls count too). Stay at 55: wait when needed.
  async function pace() {
    calls = calls.filter((t) => t > now() - WINDOW);
    if (calls.length >= MAX_CALLS) {
      const wait = calls[calls.length - MAX_CALLS] + WINDOW - now() + 1000;
      log("Pacing calls to the CleanByte server: waiting " + Math.round(wait / 1000) + " s.");
      await sleep(wait);
      calls = calls.filter((t) => t > now() - WINDOW);
    }
    calls.push(now());
  }

  async function rpc(fn, body) {
    let lastProblem = "";
    for (let attempt = 0; attempt < tries; attempt++) {
      if (attempt) { const wait = baseWait * Math.pow(2, attempt - 1); log("Waiting " + Math.round(wait / 1000) + " s before trying again (" + lastProblem + ")."); await sleep(wait); }
      let res, text;
      await pace();
      try {
        res = await doFetch(url + "/rest/v1/rpc/" + fn, {
          method: "POST",
          headers: { "Content-Type": "application/json", apikey: opts.publishableKey },
          body: JSON.stringify(body)
        });
        text = await res.text();
      } catch (e) { lastProblem = "network problem"; continue; }
      let data = null; try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
      const code = data && data.code;
      if (res.status === 429 || code === "PT429") { lastProblem = "too many calls"; continue; }
      if (res.status === 401 || code === "PT401") throw serverError("The CleanByte server refused this scanner's token. It may have been revoked: ask an Admin for a new scanner token.");
      if (res.status >= 500) { lastProblem = "server problem " + res.status; continue; }
      if (res.status !== 200) throw serverError("The CleanByte server answered " + res.status + (code ? " (" + code + ")" : "") + ".");
      return data;
    }
    throw serverError("The CleanByte server could not be reached after " + tries + " tries (" + lastProblem + ").");
  }

  // The billing report: one single attempt, no retries and no pacing wait (it must never hold up the end of a run).
  // The call still counts in the pacing history. Aborted after usageTimeout ms (default 10 s).
  async function usageOnce(bytes, sources) {
    calls.push(now());
    const ctl = typeof AbortController === "function" ? new AbortController() : null;
    const t = ctl ? setTimeout(() => ctl.abort(), opts.usageTimeout || 10000) : null;
    if (t && t.unref) t.unref();
    try {
      const res = await doFetch(url + "/rest/v1/rpc/scanner_usage", {
        method: "POST",
        headers: { "Content-Type": "application/json", apikey: opts.publishableKey },
        body: JSON.stringify({ p_token: opts.token, p_bytes: Math.max(0, Math.round(Number(bytes) || 0)), p_sources: Math.max(0, Math.round(Number(sources) || 0)) }),
        signal: ctl ? ctl.signal : undefined
      });
      const text = await res.text();
      let data = null; try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
      if (res.status !== 200) return { ok: false, error: "server answered " + res.status + (data && data.code ? " (" + data.code + ")" : "") };
      return data;
    } finally { if (t) clearTimeout(t); }
  }

  return {
    setHistory: (list) => { calls = (Array.isArray(list) ? list : []).filter((t) => typeof t === "number").sort((a, b) => a - b); },
    history: () => calls.filter((t) => t > now() - WINDOW),
    keys: () => rpc("scanner_keys", { p_token: opts.token }),
    put: (items) => rpc("scanner_put", { p_token: opts.token, p_items: items }),
    // 0033: archived-id parts, a page at a time from part number `from` -> {parts: [{idx, hash, blob}], next}.
    mapParts: (from) => rpc("scanner_map_parts", { p_token: opts.token, p_from: from }),
    usage: usageOnce
  };
}

module.exports = { createSupabase, batches, LIMITS };
