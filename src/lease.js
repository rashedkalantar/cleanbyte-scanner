// One scanner run at a time. A lease object (lease.json) in the state bucket, created only if it does not exist
// (Cloud Storage ifGenerationMatch = 0) or taken over only if it expired, at the generation that was read. The running
// job renews it (every few minutes and at checkpoints); a run that finds a live lease does nothing.
// Renewals are serialized: one renewal at a time, and callers that arrive meanwhile wait for that same renewal, so the
// timer and a checkpoint can never race each other at the same generation.
// A check holds a short lease (CHECK_TTL, well under the check job's 15-minute timeout), so a check killed by Cloud Run
// blocks the next checks for minutes only. A full pass may take over a live lease held by a check (opts.preempt): the
// check finds out at its next renewal and stops without saving.
"use strict";
const nodeCrypto = require("crypto");

const NAME = "lease.json";
const TTL = 30 * 60 * 1000;
const CHECK_TTL = 6 * 60 * 1000;

class LeaseLost extends Error {
  constructor() { super("Another scanner run took over: this run stops without saving."); this.name = "LeaseLost"; }
}

// Returns a lease {renew(), touch(), release(), lost, holder} or null when another run holds a live lease.
async function acquire(store, opts) {
  const now = opts.now || Date.now, ttl = opts.ttl || TTL;
  const holder = opts.holder || nodeCrypto.randomBytes(8).toString("hex");
  const started = now();
  const value = () => ({ holder, mode: opts.mode, started, expires: now() + ttl });
  const cur = await store.getGen(NAME);
  const live = cur && cur.value && cur.value.holder !== holder && cur.value.expires > now();
  if (live && !(opts.preempt && cur.value.mode === "check")) return null;
  let gen = await store.putIf(NAME, value(), cur ? cur.gen : 0);
  if (!gen) return null;   // someone else was faster
  let last = now(), lost = false, inflight = null;

  async function doRenew() {
    const g = await store.putIf(NAME, value(), gen);
    if (!g) { lost = true; throw new LeaseLost(); }
    gen = g; last = now();
  }
  const lease = {
    holder,
    get lost() { return lost; },
    renew() {
      if (lost) return Promise.reject(new LeaseLost());
      if (!inflight) inflight = doRenew().finally(() => { inflight = null; });
      return inflight;
    },
    // Renew when a third of the time has passed (called at checkpoints: each person, each call to CleanByte).
    touch() {
      if (lost) return Promise.reject(new LeaseLost());
      if (inflight) return inflight;
      return now() - last > ttl / 3 ? lease.renew() : Promise.resolve();
    },
    async release() {
      if (inflight) { try { await inflight; } catch (e) { /* lost */ } }
      if (lost) return;
      try { await store.putIf(NAME, { holder, mode: opts.mode, started, expires: 0, released: now() }, gen); } catch (e) { /* expires anyway */ }
    }
  };
  return lease;
}

module.exports = { acquire, LeaseLost, NAME, TTL, CHECK_TTL };
