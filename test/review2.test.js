"use strict";
// Review round 2 (Task 5): the ledger belongs to the lease holder; renewals are serialized; shard hashes checked;
// only "Drive unavailable" skips a person; a run that lost its lease exits 5.
const test = require("node:test");
const assert = require("node:assert");
const F = require("../testkit/fakes.js");
const { run } = require("../src/scan.js");
const { createSupabase } = require("../src/supabase.js");
const { memoryStore } = require("../src/state.js");
const { loadState } = require("../src/statefiles.js");
const lease = require("../src/lease.js");

const NOW = Date.parse("2026-12-05T08:00:00.000Z");
async function setup() {
  const w = await F.world(), srv = F.server(w), g = F.google(), store = memoryStore(), logs = [];
  srv.map = await F.envelope(w);
  const supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: srv.fetch, sleep: async () => {}, baseWait: 1 });
  const deps = { config: F.config(w), google: g, supabase, store, log: (m) => logs.push(m), now: () => NOW, sleep: async () => {} };
  return { w, srv, g, store, logs, deps, go: (mode, extra) => run(Object.assign({}, deps, extra || {}), { mode }) };
}

test("a full pass that never got the lease does not write back a stale ledger", async () => {
  const t = await setup();
  await t.store.put("ledger.json", { v: 1, counter: 1, calls: [] });
  // (A check's lease is taken over by a full pass since the final review fix I2; another full pass's lease is not.)
  await t.store.put("lease.json", { holder: "full-run", mode: "full", started: NOW, expires: NOW + 20 * 60000 });
  let n = 0;
  // While the full pass waits, the running pass accepts a newer map (counter 7) and saves the ledger.
  const r = await t.go("full", { sleep: async () => { if (++n === 1) await t.store.put("ledger.json", { v: 1, counter: 7, calls: [NOW] }); } });
  assert.strictEqual(r.mode, "skipped");
  assert.strictEqual(t.store.peek("ledger.json").counter, 7);
  assert.deepStrictEqual(t.store.peek("ledger.json").calls, [NOW]);
});

test("two renewals at once keep the lease", async () => {
  const store = memoryStore();
  let clock = 1000;
  const a = await lease.acquire(store, { mode: "full", ttl: 60000, now: () => clock, holder: "a" });
  clock += 30000;
  await Promise.all([a.touch(), a.renew(), a.touch()]);
  clock += 30000;
  await a.renew();
  assert.strictEqual(store.peek("lease.json").holder, "a");
  assert.strictEqual(store.peek("lease.json").expires, clock + 60000);
});

test("a shard whose content does not match the meta: a check waits for the full pass, which rebuilds the state", async () => {
  const t = await setup();
  await t.go("full");
  assert.ok(await loadState(t.store));
  const shard = t.store.names().find((x) => x.indexOf("state/files/") === 0);
  const v = t.store.peek(shard); v.files = {};
  await t.store.put(shard, v);
  assert.strictEqual(await loadState(t.store), null);
  t.g.calls.length = 0;
  const r = await t.go("check");
  assert.strictEqual(r.waiting, "full");
  assert.ok(!t.g.calls.includes("listTree"));
  await t.go("full");
  assert.ok(await loadState(t.store));
});

test("only 'Drive unavailable' skips a person; 429, 5xx and rate limits are retried, then stop the run", async () => {
  const t = await setup();
  t.deps.config.rootFolder = "";
  t.g.failOnce = { "listOwned:carol@co.example": { code: 503 } };      // one hiccup: retried, carol read normally
  const r = await t.go("full");
  assert.strictEqual(r.files, 5);
  assert.ok(!t.logs.some((l) => /skipped/.test(l)));
  for (const err of [{ code: 429 }, { code: 500 }, { code: 403, errors: [{ reason: "userRateLimitExceeded" }] }]) {
    const t2 = await setup();
    t2.deps.config.rootFolder = "";
    t2.g.fail["listOwned:carol@co.example"] = err;
    await assert.rejects(t2.go("full"), (e) => e.exitCode === 3, JSON.stringify(err));
  }
  const t3 = await setup();
  t3.deps.config.rootFolder = "";
  t3.g.fail["listOwned:carol@co.example"] = { code: 404, errors: [{ reason: "notFound" }] };
  const r3 = await t3.go("full");
  assert.strictEqual(r3.files, 4);
});

test("a run that lost its lease exits with code 5", () => {
  const { exitCodeFor } = require("../src/main.js");
  assert.strictEqual(exitCodeFor({ mode: "stopped" }), 5);
  assert.strictEqual(exitCodeFor({ mode: "skipped" }), 0);
  assert.strictEqual(exitCodeFor({ mode: "check" }), 0);
});
