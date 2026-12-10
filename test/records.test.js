// Part 3, Task 5: the scanner protects records (guesses with a v1 map, confirmed folders and periods with a v2 map)
// and reports audit numbers per group in scan-status-google. Fakes only, no network.
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const F = require("../testkit/fakes.js");
const S = require("../shared/scanmodel.js");
const M = require("../shared/scannermap.js");
const { run } = require("../src/scan.js");
const { createSupabase } = require("../src/supabase.js");
const { memoryStore } = require("../src/state.js");

const NOW = Date.parse("2026-12-05T08:00:00.000Z");
const OLD = "2021-03-01T10:00:00.000Z";   // over 3 years old, inside the 10-year accounting period

async function setup(o) {
  o = o || {};
  const w = await F.world(), srv = F.server(w), g = F.google(), store = memoryStore();
  g.files.push(F.f("r1", "Invoice March 2021.pdf", "alice@co.example", { modifiedTime: OLD, createdTime: OLD, parents: ["fin1"] }));
  g.files.push(F.f("r2", "Q1 numbers.xlsx", "alice@co.example", { modifiedTime: OLD, createdTime: OLD, parents: ["fin1"] }));
  srv.map = await F.envelope(w, o.map);
  const supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: srv.fetch, sleep: async () => {}, baseWait: 1 });
  const deps = { config: F.config(w), google: g, supabase, store, log: () => {}, now: () => NOW };
  return { w, srv, g, go: (mode) => run(deps, { mode }) };
}
async function opened(t, name) {
  const items = t.srv.puts.flat().filter((i) => i.name === name);
  return JSON.parse((await F.openRow(t.w, items[items.length - 1])).v);
}
const DELETING = ["delete", "keepone"];   // compress keeps records in the zip (task 7, 2026-12-09)

test("v1 map guesses still protect", async () => {
  const t = await setup();
  await t.go("full");
  const fin = await opened(t, "scan-google/dept:finance/b:");
  const r1 = fin.files.find((x) => x.id === "r1");
  assert.deepStrictEqual(r1.pids, ["fin1", "root1"]);                     // ancestor folder ids, nearest first, root last
  assert.strictEqual(r1.rec.type, "accounting");
  const f1 = fin.findings.filter((x) => x.id === "r1");
  assert.ok(f1.length && f1.every((x) => x.prot && x.cat === "oldrec"), "listed as a record to keep, not as waste");
  // the unguessed old file next to it is ordinary waste
  assert.ok(fin.findings.some((x) => x.id === "r2" && x.cat === "old" && !x.prot));
  const meta = await opened(t, "scan-google/dept:finance/meta");
  const wasteIds = fin.findings.filter((x) => ["large", "public", "duprec", "oldrec"].indexOf(x.cat) < 0).map((x) => x.id);
  assert.ok(wasteIds.indexOf("r1") < 0);
  assert.strictEqual(meta.totals.wasteFiles, wasteIds.length);
  // the dashboard's plans from the same files never put r1 in a delete-type plan
  const res = S.analyse(fin.files.map((x) => ({ id: x.id, name: x.name, path: x.path, mimeType: x.mime, size: x.bytes, md5Checksum: x.md5 || undefined, createdTime: x.created, modifiedTime: x.modified, pids: x.pids, owners: [] })), { now: NOW });
  for (const p of res.plans) if (DELETING.indexOf(p.type) >= 0) assert.ok(!p.files.some((x) => x.id === "r1"), p.id);
});

test("scanner status carries audit numbers per group", async () => {
  // v2 map: the Admin marked the finance folder "Not a record"; accounting kept 12 years.
  const t = await setup({ map: { records: { "dept:finance": { fin1: { type: "none", admin: true } } }, periods: { accounting: 12, tax: 7, vat: 5 } } });
  await t.go("full");
  const status = await opened(t, "scan-status-google");
  const a = status.groups["dept:finance"].audit;
  assert.ok(a, "audit numbers in the status");
  assert.strictEqual(a.files, 4);                       // a1, a3, r1, r2
  assert.strictEqual(a.findableKnown, 4);               // every file carries its folder ids
  // "Not a record" from an Admin beats the guess for r1; a1 stays a possible record only because its exact copy a2
  // (in hr, guessed "invoice") is one: every copy of a record is protected.
  assert.deepStrictEqual(a.records, { possible: 1, confirmed: 0 });
  assert.ok(!JSON.stringify(status).includes("Invoice"), "numbers only");
  const fin = await opened(t, "scan-google/dept:finance/b:");
  assert.ok(fin.findings.some((x) => x.id === "r1" && x.cat === "old" && !x.prot));   // now ordinary waste
  // the same files and map in the browser's model give the same totals
  const doc = await F.mapDoc(t.w, { records: { "dept:finance": { fin1: { type: "none", admin: true } } }, periods: { accounting: 12, tax: 7, vat: 5 } });
  const map = M.scanMap(doc); map.left = ["dave@co.example"];
  const raw = t.g.files.filter((f) => !f.driveId || f.driveId === "sd1").map((f) => Object.assign({}, f, { path: f.parents[0] === "fin1" ? "CleanByte test folder / Finance stuff" : "CleanByte test folder", pids: (f.parents[0] === "fin1" ? ["fin1"] : []).concat(["root1"]) }));
  const st = S.build(raw, map, { root: { name: "CleanByte test folder" }, now: NOW, records: Object.assign(M.recordsOpts(doc), { groupOf: (f) => S.groupFor(f, map) }) });
  const want = S.statusOf(st.scopes, NOW).groups;
  for (const g of Object.keys(want)) {
    assert.deepStrictEqual(status.groups[g].audit.records, want[g].audit.records, g);
    assert.strictEqual(status.groups[g].wasteFiles, want[g].wasteFiles, g);
    assert.strictEqual(status.groups[g].audit.findableKnown, want[g].audit.findableKnown, g);
  }
});

test("v2 map: a confirmed folder protects what the guess would not", async () => {
  const t = await setup({ map: { records: { "dept:finance": { fin1: { type: "vat", admin: true } } } } });
  await t.go("full");
  const fin = await opened(t, "scan-google/dept:finance/b:");
  assert.ok(fin.findings.some((x) => x.id === "r2" && x.cat === "oldrec" && x.prot));
  const status = await opened(t, "scan-status-google");
  assert.strictEqual(status.groups["dept:finance"].audit.records.confirmed, 3);   // a1, r1, r2 sit in fin1
});

// --- Task 7 review fix 3: the map carries the files CleanByte archived, so scanner results never suggest them again ---
test("v2 map: archived file ids and the company's archive folder are honoured by the scanner", async () => {
  const t = await setup({ map: { archived: { google: { ids: ["r2"], dest: "Finance stuff" } } } });
  await t.go("full");
  const fin = await opened(t, "scan-google/dept:finance/b:");
  assert.ok(!fin.findings.some((x) => x.id === "r2"), "r2 was archived by CleanByte: not suggested");
  assert.deepStrictEqual(M.archivedOpts({ v: 2, archived: { google: { ids: ["a", "b"], dest: "Old" } } }, "google"), { archivedKeys: { a: true, b: true }, archiveDir: "Old" });
  assert.deepStrictEqual(M.archivedOpts({ v: 2, archived: { google: { ids: ["a"] } } }, "dropbox"), { archivedKeys: {}, archiveDir: undefined });
  assert.deepStrictEqual(M.archivedOpts({ v: 1 }, "google"), { archivedKeys: {}, archiveDir: undefined });
});
test("map check: the archived list must be ids per known storage, and not too long", () => {
  const base = { v: 2, companyId: "c", counter: 1, issuedAt: 1, adminId: "a", owners: {}, left: [], keys: { company: { version: 1, fingerprint: "F" } }, records: {}, periods: { accounting: 10, tax: 7, vat: 5 } };
  M.check(Object.assign({}, base, { archived: { google: { ids: ["x"], dest: "Archive" }, dropbox: { ids: [] } } }));
  assert.throws(() => M.check(Object.assign({}, base, { archived: { ftp: { ids: [] } } })), /archived/);
  assert.throws(() => M.check(Object.assign({}, base, { archived: { google: { ids: [5] } } })), /archived/);
  assert.throws(() => M.check(Object.assign({}, base, { archived: { google: { ids: [], dest: "../x" } } })), /archived/);
  assert.throws(() => M.check(Object.assign({}, base, { archived: { google: { ids: new Array(M.ARCHIVED_MAX + 1).fill("i") } } })), /archived/);
});
test("review 2: the archive folder is read relative to the scanner's own root (same folder as the dashboard's)", () => {
  const doc = { v: 2, archived: { google: { ids: [], dest: "Archive", base: "CleanByte test folder" }, dropbox: { ids: [], dest: "Old files", base: "CleanByte test folder" } } };
  assert.strictEqual(M.archivedOpts(doc, "google", "CleanByte test folder").archiveDir, "Archive", "root folder mode: same path");
  assert.strictEqual(M.archivedOpts(doc, "google", "").archiveDir, "CleanByte test folder/Archive", "whole-drive mode: below My Drive");
  assert.strictEqual(M.archivedOpts(doc, "google", "Another root").archiveDir, undefined, "another root: cannot be mapped");
  assert.strictEqual(M.archivedOpts(doc, "dropbox", "/CleanByte test folder").archiveDir, "Old files");
});

// --- No limits (2026-12-10): archived ids past ARCHIVED_MAX go in extra sealed parts, listed by hash in the signed map ---
test("no limits: archived ids beyond one item are split into parts the scanner opens; a part not listed in the map is ignored", async () => {
  const N = M.ARCHIVED_MAX;
  const ids = Array.from({ length: N * 2 + 5 }, (_, i) => "x" + i).concat(["r2"]);
  const split = await M.splitArchived({ google: { ids, dest: "Finance stuff" } });
  assert.strictEqual(split.archived.google.ids.length, N);
  assert.strictEqual(split.archived.google.parts.length, 2);
  assert.strictEqual(split.parts.length, 2);
  const t = await setup({ map: { archived: split.archived } });
  t.srv.parts = [];
  // 0033 rows: a stray part whose hash the signed map does not list is never fetched
  t.srv.parts.push({ hash: "f".repeat(64), blob: await M.makeArchivedPart({ src: "google", ids: ["r1"] }, F.config(t.w).companyId, t.w.seal.publicJwk) });
  for (const p of split.parts) t.srv.parts.push({ hash: p.hash, blob: await M.makeArchivedPart(p, F.config(t.w).companyId, t.w.seal.publicJwk) });
  // a forged part under a listed hash (its content does not match the hash) is fetched but ignored
  t.srv.parts.push({ hash: split.parts[0].hash, blob: await M.makeArchivedPart({ src: "google", ids: ["r1"] }, F.config(t.w).companyId, t.w.seal.publicJwk) });
  await t.go("full");
  assert.deepStrictEqual(t.srv.partCalls, [1, 2, 3], "paged from the first listed part; the unlisted one is skipped");
  const fin = await opened(t, "scan-google/dept:finance/b:");
  assert.ok(!fin.findings.some((x) => x.id === "r2"), "r2 (in the last part) was archived by CleanByte: not suggested");
  assert.ok(fin.findings.some((x) => x.id === "r1"), "r1 only in a forged part: still suggested");
});
