"use strict";
// One run covers every configured source (Google, then Dropbox). One test per Review Focus line of the plan.
const test = require("node:test");
const assert = require("node:assert");
const F = require("../testkit/fakes.js");
const { run } = require("../src/scan.js");
const { createSupabase } = require("../src/supabase.js");
const { memoryStore, prefixStore } = require("../src/state.js");
const { loadState } = require("../src/statefiles.js");
const { createDropbox } = require("../src/dropbox.js");
const { exitCodeFor, sourcesFor } = require("../src/main.js");

const NOW = Date.parse("2026-12-05T08:00:00.000Z");
const FOLDER = "application/vnd.google-apps.folder";
const D = "2026-11-20T10:00:00.000Z";
const OWNER = [{ displayName: "Alice Person", emailAddress: "alice@co.example" }];

function dfolder(dp, parent) { return { id: dp.toLowerCase(), name: dp.split("/").pop(), mimeType: FOLDER, dp, parents: [parent], owners: OWNER }; }
function dfile(id, dp, parent, o) {
  return Object.assign({ id, name: dp.split("/").pop(), mimeType: "image/jpeg", size: 2000, md5Checksum: "h-" + id, createdTime: D, modifiedTime: D,
    owners: OWNER, permissions: [], webViewLink: "https://www.dropbox.com/home", dp, rev: "rev-" + id, parents: [parent] }, o || {});
}
function dropboxTree() {
  return {
    folders: [dfolder("/Photos", "dropbox-root"), dfolder("/Photos/Old", "/photos"), dfolder("/Backup", "dropbox-root")],
    files: [
      dfile("id:d1", "/Photos/beach.jpg", "/photos", { md5Checksum: "same" }),
      dfile("id:d2", "/Backup/beach.jpg", "/backup", { md5Checksum: "same", createdTime: "2026-11-22T10:00:00.000Z" }),
      dfile("id:d3", "/Photos/Old/cat.jpg", "/photos/old"),
      dfile("id:d4", "/Photos/Old/dog.jpg", "/photos/old", { size: 500 })
    ]
  };
}

async function setup(o) {
  o = o || {};
  const w = await F.world(), srv = F.server(w), g = F.google(), store = memoryStore(), logs = [], errors = [];
  const dbx = o.dropboxReader || F.dropbox(Object.assign({ email: "alice@co.example" }, dropboxTree()));
  srv.map = await F.envelope(w);
  const supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: srv.fetch, sleep: async () => {}, baseWait: 1 });
  const config = Object.assign(F.config(w), { sources: o.sources || ["google", "dropbox"], dropboxRoot: "" });
  const sources = [];
  if (config.sources.indexOf("google") >= 0) sources.push({ name: "google", reader: g, store });
  if (config.sources.indexOf("dropbox") >= 0) sources.push({ name: "dropbox", reader: dbx, store: prefixStore(store, "dropbox/") });
  const deps = { config, supabase, store, sources, log: (m) => logs.push(m), logError: (m) => errors.push(m), now: () => NOW, sleep: async () => {} };
  return { w, srv, g, dbx, store, logs, errors, deps, go: (mode) => run(deps, { mode }) };
}
const allPut = (srv) => srv.puts.flat();
function last(srv, re) { const l = allPut(srv).filter((i) => re.test(i.name)); return l[l.length - 1]; }
async function filesOf(t, name) { const it = last(t.srv, new RegExp("^" + name.replace(/[/:]/g, "\\$&") + "$")); return it ? JSON.parse((await F.openRow(t.w, it)).v) : null; }

test("dropbox full pass writes scan-dropbox items and scan-status-dropbox (source \"dropbox\"), sealed and signed", async () => {
  const t = await setup();
  const r = await t.go("full");
  assert.strictEqual(r.mode, "full");
  assert.ok(!r.exitCode);
  const items = allPut(t.srv).filter((i) => /dropbox/.test(i.name));
  assert.ok(items.length > 0);
  for (const it of items) {
    assert.ok(/^scan-dropbox\/dept:[a-z0-9_-]+\/(b:[01]*|meta)$/.test(it.name) || it.name === "scan-status-dropbox", it.name);
    assert.strictEqual(it.signer, F.SCANNER);
    await F.openRow(t.w, it);   // signature checked, unlocked with the department key
  }
  const fin = await filesOf(t, "scan-dropbox/dept:finance/b:");   // alice@co.example -> finance in the map
  assert.deepStrictEqual(fin.files.map((x) => x.id).sort(), ["id:d1", "id:d2", "id:d3", "id:d4"]);
  const d3 = fin.files.find((x) => x.id === "id:d3");
  assert.strictEqual(d3.dp, "/Photos/Old/cat.jpg");                // the dashboard's Dropbox undo needs dp and rev
  assert.strictEqual(d3.rev, "rev-id:d3");
  assert.strictEqual(d3.path, "Dropbox / Photos / Old");
  const status = JSON.parse((await F.openRow(t.w, last(t.srv, /^scan-status-dropbox$/))).v);
  assert.strictEqual(status.source, "dropbox");
  assert.strictEqual(status.by, "scanner");
  assert.strictEqual(status.groups["dept:finance"].files, 4);
  // Google's part is written as always, under its own names.
  assert.ok(last(t.srv, /^scan-status-google$/));
  // The Dropbox state lives under dropbox/; lease and ledger stay shared.
  assert.ok(t.store.peek("dropbox/state/meta.json"));
  assert.ok(t.store.peek("state/meta.json"));
  assert.ok(!t.store.names().some((n) => /^dropbox\/(lease|ledger)/.test(n)));
});

test("dropbox check: a deleted folder removes every file under it", async () => {   // Review Focus 1
  const t = await setup();
  await t.go("full");
  t.dbx.pending = [
    { fileId: null, removed: true, removedPath: "/photos/old" },          // a folder: d3 and d4 inside it
    { fileId: null, removed: true, removedPath: "/backup/beach.jpg" }     // one file, known by id in the state
  ];
  t.srv.puts.length = 0;
  const r = await t.go("check");
  assert.ok(!r.exitCode);
  const fin = await filesOf(t, "scan-dropbox/dept:finance/b:");
  assert.deepStrictEqual(fin.files.map((x) => x.id), ["id:d1"]);
  const st = await loadState(prefixStore(t.store, "dropbox/"));
  assert.deepStrictEqual(Object.keys(st.files), ["id:d1"]);
  assert.ok(!st.folders["/photos/old"]);
  assert.ok(st.folders["/photos"]);
  const status = JSON.parse((await F.openRow(t.w, last(t.srv, /^scan-status-dropbox$/))).v);
  assert.strictEqual(status.changes.removed, 3);
});

test("dropbox reset during a check → dropbox waits for the full job; google part of the same run still writes", async () => {   // Review Focus 2
  const t = await setup();
  await t.go("full");
  const before = t.store.peek("dropbox/state/meta.json");
  t.dbx.expired = true;
  t.g.pending["admin@co.example"] = [{ fileId: "a4", removed: true, file: null }];
  t.srv.puts.length = 0;
  const r = await t.go("check");
  assert.ok(!r.exitCode);
  assert.strictEqual(exitCodeFor(r), 0);
  assert.strictEqual(r.sources.dropbox.waiting, "full");
  assert.strictEqual(r.sources.google.mode, "check");
  assert.ok(last(t.srv, /^scan-status-google$/));
  assert.ok(!allPut(t.srv).some((i) => /dropbox/.test(i.name)));
  assert.deepStrictEqual(t.store.peek("dropbox/state/meta.json"), before);
  assert.ok(t.logs.some((m) => /Dropbox/.test(m) && /full pass/.test(m)));
});

test("dropbox invalid_grant → google still writes; run reports exit 3; no token text in any log line", async () => {   // Review Focus 3
  const SECRET = "SECRET-refresh-token-0123456789";
  const fetch = async (url, init) => {
    if (String(init.body || "").indexOf(SECRET) < 0 && /oauth2/.test(url)) throw new Error("token not sent");
    return { status: 400, headers: { get: () => null }, json: async () => ({ error: "invalid_grant", error_description: "refresh token " + SECRET + " is invalid" }), text: async () => "" };
  };
  const t = await setup({ dropboxReader: createDropbox({ refreshToken: SECRET, fetch, sleep: async () => {} }) });
  const r = await t.go("full");
  assert.strictEqual(r.exitCode, 3);
  assert.strictEqual(exitCodeFor(r), 3);
  assert.deepStrictEqual(r.failed, ["dropbox"]);
  assert.ok(last(t.srv, /^scan-status-google$/));
  assert.ok(t.store.peek("state/meta.json"));
  assert.ok(!t.store.names().some((n) => n.indexOf("dropbox/") === 0));
  // The failure line goes to the error log (stderr in main.js), not the normal log.
  assert.ok(t.errors.some((m) => /Dropbox refused the sign-in \(400 invalid_grant\)/.test(m)));
  assert.ok(!t.logs.some((m) => /Dropbox part stopped/.test(m)));
  for (const m of t.logs.concat(t.errors)) assert.ok(m.indexOf(SECRET) < 0, m);
  assert.ok(!t.srv.bodies.some((b) => String(b).indexOf(SECRET) >= 0));
});

test("google fails (users() refused) → dropbox still writes its items and status; exit 3", async () => {
  const t = await setup();
  t.g.users = async () => { throw Object.assign(new Error("Google error"), { code: 403 }); };
  const r = await t.go("full");
  assert.strictEqual(r.exitCode, 3);
  assert.strictEqual(exitCodeFor(r), 3);
  assert.deepStrictEqual(r.failed, ["google"]);
  assert.ok(last(t.srv, /^scan-status-dropbox$/));
  assert.ok(last(t.srv, /^scan-dropbox\/dept:finance\/b:/));
  assert.ok(!allPut(t.srv).some((i) => /google/.test(i.name)));
  assert.ok(t.store.peek("dropbox/state/meta.json"));
  assert.ok(!t.store.peek("state/meta.json"));
  assert.ok(t.errors.some((m) => /^Google part stopped: Google refused or failed while reading the user directory \(403\)\./.test(m)));
  assert.strictEqual(t.srv.usage[0].sources, 1);
});

test("google-only config: no dropbox/ state object written", async () => {   // Review Focus 4
  // Through main.js: the Dropbox reader is never built for a google-only config.
  let built = [];
  const make = { google: () => { built.push("google"); return {}; }, dropbox: () => { built.push("dropbox"); return {}; } };
  const plain = memoryStore();
  const list = sourcesFor({ sources: ["google"] }, plain, make);
  assert.deepStrictEqual(list.map((s) => s.name), ["google"]);
  assert.strictEqual(list[0].store, plain);
  assert.deepStrictEqual(built, ["google"]);
  built = [];
  assert.deepStrictEqual(sourcesFor({ sources: ["google", "dropbox"] }, plain, make).map((s) => s.name), ["google", "dropbox"]);
  assert.deepStrictEqual(built, ["google", "dropbox"]);
  // A google-only run, full then check.
  const t = await setup({ sources: ["google"] });
  const r = await t.go("full");
  assert.strictEqual(r.mode, "full");
  await t.go("check");
  assert.ok(!t.store.names().some((n) => n.indexOf("dropbox/") === 0));
  assert.strictEqual(t.dbx.calls.length, 0);
  assert.ok(!allPut(t.srv).some((i) => /dropbox/.test(i.name)));
  assert.strictEqual(t.srv.usage[0].sources, 1);
});

test("usage after a full run with both sources: one call, bytes = google + dropbox, sources = 2; with dropbox failing: sources = 1", async () => {
  const g1 = await setup({ sources: ["google"] });
  await g1.go("full");
  const gBytes = g1.srv.usage[0].bytes;
  const dBytes = dropboxTree().files.reduce((a, f) => a + f.size, 0);
  const t = await setup();
  await t.go("full");
  assert.strictEqual(t.srv.usage.length, 1);
  assert.strictEqual(t.srv.usage[0].sources, 2);
  assert.strictEqual(t.srv.usage[0].bytes, gBytes + dBytes);
  const t2 = await setup();
  t2.dbx.fail.listTree = { code: 500 };
  const r = await t2.go("full");
  assert.strictEqual(r.exitCode, 3);
  assert.strictEqual(t2.srv.usage.length, 1);
  assert.strictEqual(t2.srv.usage[0].sources, 1);
  assert.strictEqual(t2.srv.usage[0].bytes, gBytes);
});

test("duplicate content across two Dropbox folders is a duplicate finding", async () => {   // Review Focus 5
  const t = await setup({ sources: ["dropbox"] });
  await t.go("full");
  const fin = await filesOf(t, "scan-dropbox/dept:finance/b:");
  const dup = fin.findings.filter((x) => x.cat === "duplicate");
  assert.deepStrictEqual(dup.map((x) => x.id), ["id:d2"]);   // the later copy in /Backup; /Photos/beach.jpg is kept
});

test("prefixStore adds the prefix to every name", async () => {
  const s = memoryStore(), p = prefixStore(s, "dropbox/");
  await p.put("state/meta.json", { a: 1 });
  assert.deepStrictEqual(s.peek("dropbox/state/meta.json"), { a: 1 });
  assert.deepStrictEqual(await p.get("state/meta.json"), { a: 1 });
  const g = await p.getGen("state/meta.json");
  assert.ok(g && g.gen);
  assert.ok(await p.putIf("state/meta.json", { a: 2 }, g.gen));
  await p.del("state/meta.json");
  assert.strictEqual(s.peek("dropbox/state/meta.json"), null);
});
