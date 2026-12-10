"use strict";
const test = require("node:test");
const assert = require("node:assert");
const { createDropbox } = require("../src/dropbox");
const { ScannerError } = require("../src/errors");

const A = "https://api.dropboxapi.com/";
const ALLOWED = ["oauth2/token", "2/users/get_current_account", "2/files/list_folder", "2/files/list_folder/continue", "2/files/list_folder/get_latest_cursor", "2/files/get_metadata", "2/sharing/list_shared_links"].map((p) => A + p);
const REFRESH = "REFRESH-SECRET-123";

// A fake fetch: routes[url] is a function (body) -> {status, json, headers}. Fails on any URL outside the allowed list.
function fake(routes) {
  const f = { calls: [] };
  f.fetch = async (url, init) => {
    if (!ALLOWED.includes(url)) throw new Error("forbidden endpoint " + url);
    const body = init.headers["Content-Type"] === "application/json" ? JSON.parse(init.body) : init.body;
    f.calls.push({ url, init, body });
    const r = routes[url.slice(A.length)];
    if (!r) throw new Error("no route " + url);
    const out = typeof r === "function" ? r(body, f.calls.filter((c) => c.url === url).length) : r;
    return { status: out.status || 200, headers: { get: (k) => (out.headers || {})[k] || null }, json: async () => out.json || {}, text: async () => JSON.stringify(out.json || {}) };
  };
  return f;
}
const base = (extra) => Object.assign({
  "oauth2/token": { json: { access_token: "ACCESS-SECRET", expires_in: 14400 } },
  "2/users/get_current_account": { json: { email: "Boss@Co.Example", name: { display_name: "Big Boss" } } },
  "2/sharing/list_shared_links": { json: { links: [{ path_lower: "/cb/a.pdf", link_permissions: { resolved_visibility: { ".tag": "public" } } }, { path_lower: "/cb/b.pdf", link_permissions: { resolved_visibility: { ".tag": "team_only" } } }], has_more: false } }
}, extra);
const mk = (f, o) => createDropbox(Object.assign({ refreshToken: REFRESH, root: "/CB", fetch: f.fetch, sleep: async () => {} }, o));
const file = (id, path, hash, extra) => Object.assign({ ".tag": "file", id, name: path.split("/").pop(), path_lower: path.toLowerCase(), path_display: path, size: 10, content_hash: hash, client_modified: "2026-01-01T00:00:00Z", server_modified: "2026-02-02T00:00:00Z" }, extra);
const folder = (id, path) => ({ ".tag": "folder", id, name: path.split("/").pop(), path_lower: path.toLowerCase(), path_display: path });

test("refresh: posts grant_type=refresh_token with client_id only; the access token is used as Bearer", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [], has_more: false, cursor: "c" } } }));
  await mk(f).listTree("/cb");
  const t = f.calls.find((c) => c.url === A + "oauth2/token");
  const p = new URLSearchParams(t.body);
  assert.strictEqual(p.get("grant_type"), "refresh_token");
  assert.strictEqual(p.get("refresh_token"), REFRESH);
  assert.strictEqual(p.get("client_id"), "qnbnigdw7zmdijx");
  assert.deepStrictEqual([...p.keys()].sort(), ["client_id", "grant_type", "refresh_token"]);
  assert.strictEqual(f.calls.filter((c) => c.url === A + "oauth2/token").length, 1);   // token reused
  for (const c of f.calls.filter((c) => c.url !== A + "oauth2/token")) assert.strictEqual(c.init.headers.Authorization, "Bearer ACCESS-SECRET");
});

test("listTree: two pages, folders and files Drive-shaped, parents by path, content_hash as md5Checksum", async () => {
  let n = 0;
  const f = fake(base({
    "2/files/list_folder": { json: { entries: [folder("id:f1", "/CB/Finance"), file("id:1", "/CB/top.txt", "h0")], has_more: true, cursor: "p2" } },
    "2/files/list_folder/continue": () => { n++; return { json: { entries: [file("id:2", "/CB/Finance/A.pdf", "h1"), file("id:3", "/CB/Finance/B.pdf", "h2")], has_more: false, cursor: "p3" } }; }
  }));
  const r = await mk(f).listTree("/cb");
  assert.strictEqual(n, 1);
  assert.deepStrictEqual(f.calls.find((c) => c.url === A + "2/files/list_folder").body, { path: "/cb", recursive: true, limit: 2000 });
  assert.strictEqual(r.folders.length, 1); assert.strictEqual(r.files.length, 3);
  const fin = r.folders[0];
  assert.strictEqual(fin.id, "/cb/finance");                      // folder id = lower-case path
  assert.strictEqual(fin.mimeType, "application/vnd.google-apps.folder");
  assert.deepStrictEqual(fin.parents, ["/cb"]);                    // top-level entry -> the root's id
  const a = r.files.find((x) => x.name === "A.pdf");
  assert.strictEqual(a.id, "id:2");                                // files keep the Dropbox id
  assert.deepStrictEqual(a.parents, ["/cb/finance"]);
  assert.strictEqual(a.md5Checksum, "h1"); assert.strictEqual(a.mimeType, "application/pdf");
  assert.strictEqual(a.createdTime, "2026-01-01T00:00:00Z"); assert.strictEqual(a.modifiedTime, "2026-01-01T00:00:00Z");   // both client_modified
  assert.strictEqual(a.dp, "/CB/Finance/A.pdf"); assert.strictEqual(a.size, 10);
  assert.deepStrictEqual(a.owners, [{ displayName: "Big Boss", emailAddress: "boss@co.example" }]);
  assert.strictEqual(a.webViewLink, "https://www.dropbox.com/home/CB/Finance");
  assert.deepStrictEqual(a.permissions, []);
  assert.strictEqual("shared" in a, false);
  assert.deepStrictEqual(r.files.find((x) => x.name === "top.txt").parents, ["/cb"]);
});

test("listTree: a public link gives permissions anyone/reader; whole Dropbox top level has parent \"\"", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [file("id:1", "/CB/a.pdf", "h"), file("id:2", "/CB/b.pdf", "h"), file("id:3", "/root.txt", "x")], has_more: false, cursor: "c" } } }));
  const r = await mk(f, { root: "" }).listTree("dropbox-root");
  assert.deepStrictEqual(r.files[0].permissions, [{ type: "anyone", role: "reader" }]);
  assert.deepStrictEqual(r.files[1].permissions, []);                // team_only is not public
  assert.deepStrictEqual(r.files[2].parents, ["dropbox-root"]);
  assert.strictEqual(r.files[2].mimeType, "text/plain");
});

test("findRoot: whole Dropbox, a folder, a missing folder, a file", async () => {
  const f = fake(base({ "2/files/get_metadata": (b) => b.path === "/CB" ? { json: { ".tag": "folder", name: "CB", path_lower: "/cb" } } : b.path === "/file.txt" ? { json: { ".tag": "file", name: "file.txt", path_lower: "/file.txt" } } : { status: 409, json: { error_summary: "path/not_found/.." } } }));
  const d = mk(f);
  assert.deepStrictEqual(await d.findRoot(""), { root: { id: "dropbox-root", name: "Dropbox" }, sameName: 1 });
  assert.deepStrictEqual(await d.findRoot("/CB"), { root: { id: "/cb", name: "CB" }, sameName: 1 });
  assert.strictEqual(await d.findRoot("/nope"), null);
  assert.strictEqual(await d.findRoot("/file.txt"), null);
  assert.deepStrictEqual((await d.findRoot()).root, { id: "/cb", name: "CB" });   // the configured root by default
});

test("users: the account's email in lower case", async () => {
  assert.deepStrictEqual(await mk(fake(base())).users(), [{ email: "boss@co.example", suspended: false, deleted: false }]);
});

test("startPageToken: get_latest_cursor on the root, recursive", async () => {
  const f = fake(base({ "2/files/list_folder/get_latest_cursor": { json: { cursor: "CUR1" } } }));
  assert.strictEqual(await mk(f).startPageToken(), "CUR1");
  assert.deepStrictEqual(f.calls.find((c) => c.url.endsWith("get_latest_cursor")).body, { path: "/CB", recursive: true });
});

test("changes: file added, file changed, file deleted (removedPath), folder deleted", async () => {
  const f = fake(base({ "2/files/list_folder/continue": (b) => b.cursor === "c1"
    ? { json: { entries: [file("id:9", "/CB/new.pdf", "n"), file("id:2", "/CB/Finance/A.pdf", "changed"), { ".tag": "deleted", name: "old.txt", path_lower: "/cb/old.txt", path_display: "/CB/old.txt" }], has_more: true, cursor: "c2" } }
    : { json: { entries: [{ ".tag": "deleted", name: "Gone", path_lower: "/cb/gone", path_display: "/CB/Gone" }, folder("id:f9", "/CB/Fresh")], has_more: false, cursor: "c3" } } }));
  const r = await mk(f).changes("x", "c1");
  assert.strictEqual(r.newStartPageToken, "c3");
  assert.strictEqual(r.changes.length, 5);
  assert.deepStrictEqual(r.changes[0].fileId, "id:9"); assert.strictEqual(r.changes[0].removed, false); assert.strictEqual(r.changes[0].file.name, "new.pdf");
  assert.strictEqual(r.changes[1].file.md5Checksum, "changed");
  assert.deepStrictEqual(r.changes[2], { fileId: null, removed: true, removedPath: "/cb/old.txt" });
  assert.deepStrictEqual(r.changes[3], { fileId: null, removed: true, removedPath: "/cb/gone" });
  assert.strictEqual(r.changes[4].fileId, "/cb/fresh"); assert.strictEqual(r.changes[4].file.mimeType, "application/vnd.google-apps.folder");
});

test("changes: reset error -> expiredToken", async () => {
  const f = fake(base({ "2/files/list_folder/continue": { status: 409, json: { error_summary: "reset/...", error: { ".tag": "reset" } } } }));
  await assert.rejects(() => mk(f).changes("x", "old"), (e) => e.expiredToken === true && !/old|ACCESS|REFRESH/.test(e.message));
});

test("invalid_grant -> dropboxError with exit code 3, message has no token text", async () => {
  const f = fake({ "oauth2/token": { status: 400, json: { error: "invalid_grant", error_description: "refresh token " + REFRESH + " is bad" } } });
  await assert.rejects(() => mk(f).users(), (e) => e instanceof ScannerError && e.exitCode === 3 && /invalid_grant/.test(e.message) && !e.message.includes(REFRESH) && !/is bad/.test(e.message));
});

test("API errors carry only the status and the first segment of error_summary", async () => {
  const f = fake(base({ "2/files/list_folder": { status: 409, json: { error_summary: "path/not_found/SECRET-DETAIL" } } }));
  await assert.rejects(() => mk(f).listTree("/cb"), (e) => e.exitCode === 3 && e.message === "Dropbox said 409 path." && !e.message.includes("SECRET"));
});

test("429 and 5xx are retried twice, honouring Retry-After (at most 30 s)", async () => {
  const waits = [];
  const f = fake(base({ "2/files/list_folder": (b, n) => n === 1 ? { status: 429, headers: { "Retry-After": "99" } } : n === 2 ? { status: 503 } : { json: { entries: [], has_more: false, cursor: "c" } } }));
  const r = await mk(f, { sleep: async (ms) => { waits.push(ms); } }).listTree("/cb");
  assert.deepStrictEqual(r, { folders: [], files: [] });
  assert.deepStrictEqual(waits, [30000, 1000]);
  const g = fake(base({ "2/files/list_folder": { status: 500 } }));
  await assert.rejects(() => mk(g).listTree("/cb"), (e) => e.exitCode === 3 && /500/.test(e.message));
  assert.strictEqual(g.calls.filter((c) => c.url.endsWith("2/files/list_folder")).length, 3);
});

test("same content in two folders -> same md5Checksum on both entries", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [file("id:1", "/CB/One/x.pdf", "SAMEHASH"), file("id:2", "/CB/Two/x copy.pdf", "SAMEHASH")], has_more: false, cursor: "c" } } }));
  const r = await mk(f).listTree("/cb");
  assert.strictEqual(r.files[0].md5Checksum, "SAMEHASH"); assert.strictEqual(r.files[1].md5Checksum, "SAMEHASH");
  assert.notStrictEqual(r.files[0].id, r.files[1].id);
});

test("only allowed endpoints are called (the fake throws on anything else)", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [file("id:1", "/CB/a.pdf", "h")], has_more: false, cursor: "c" } }, "2/files/list_folder/continue": { json: { entries: [], has_more: false, cursor: "d" } },
    "2/files/list_folder/get_latest_cursor": { json: { cursor: "c" } }, "2/files/get_metadata": { json: { ".tag": "folder", name: "CB", path_lower: "/cb" } } }));
  const d = mk(f);
  await d.users(); await d.findRoot(); await d.startPageToken(); await d.listTree("/cb"); await d.changes("x", "c"); await d.sharedLinkIds();
  for (const c of f.calls) assert.ok(ALLOWED.includes(c.url), c.url);
});

test("tokens never appear in returned values", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [file("id:1", "/CB/a.pdf", "h")], has_more: false, cursor: "c" } } }));
  const s = JSON.stringify(await mk(f).listTree("/cb"));
  assert.ok(!s.includes(REFRESH) && !s.includes("ACCESS-SECRET"));
});

test("fix1: file entries carry rev (folders do not need it)", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [file("id:1", "/CB/a.pdf", "h", { rev: "rev123" })], has_more: false, cursor: "c" } } }));
  assert.strictEqual((await mk(f).listTree("/cb")).files[0].rev, "rev123");
});

test("fix2/3: whole Dropbox (root \"\", \"/\", \" / \") uses dropbox-root and lists path \"\"; folder root trailing slash stripped", async () => {
  for (const root of ["", "/", " / "]) {
    const f = fake(base({ "2/files/list_folder": { json: { entries: [folder("id:f", "/Top"), file("id:1", "/Top/a.txt", "h")], has_more: false, cursor: "c" } }, "2/files/list_folder/get_latest_cursor": { json: { cursor: "X" } } }));
    const d = mk(f, { root });
    assert.strictEqual((await d.findRoot()).root.id, "dropbox-root");
    const r = await d.listTree("dropbox-root");
    assert.deepStrictEqual(f.calls.find((c) => c.url.endsWith("2/files/list_folder")).body.path, "");
    assert.deepStrictEqual(r.folders[0].parents, ["dropbox-root"]); assert.deepStrictEqual(r.files[0].parents, ["/top"]);
    await d.startPageToken();
    assert.strictEqual(f.calls.find((c) => c.url.endsWith("get_latest_cursor")).body.path, "");
  }
  const g = fake(base({ "2/files/list_folder/get_latest_cursor": { json: { cursor: "X" } } }));
  await mk(g, { root: " /CB/ " }).startPageToken();
  assert.strictEqual(g.calls.find((c) => c.url.endsWith("get_latest_cursor")).body.path, "/CB");
});

test("fix4: a repeated cursor stops list_folder/continue, changes and shared links", async () => {
  const stall = (e) => e.exitCode === 3 && e.message === "Dropbox kept sending the same page.";
  const a = fake(base({ "2/files/list_folder": { json: { entries: [], has_more: true, cursor: "p1" } }, "2/files/list_folder/continue": { json: { entries: [], has_more: true, cursor: "p1" } } }));
  await assert.rejects(() => mk(a).listTree("/cb"), stall);
  const b = fake(base({ "2/files/list_folder/continue": { json: { entries: [], has_more: true, cursor: "c1" } } }));
  await assert.rejects(() => mk(b).changes("x", "c1"), stall);
  const c = fake(base({ "2/sharing/list_shared_links": { json: { links: [], has_more: true, cursor: "s" } }, "2/files/list_folder": { json: { entries: [], has_more: false, cursor: "c" } } }));
  await assert.rejects(() => mk(c).listTree("/cb"), stall);
});

test("no limits: no page limit (12,000 pages read to the end); a cursor seen before still stops it", async () => {
  let n = 0;
  const f = fake(base({ "2/files/list_folder": { json: { entries: [], has_more: true, cursor: "p0" } }, "2/files/list_folder/continue": () => ({ json: { entries: [], has_more: ++n < 12000, cursor: "p" + n } }) }));
  await mk(f).listTree("/cb");
  assert.equal(n, 12000);
  let m = 0;
  const g = fake(base({ "2/files/list_folder": { json: { entries: [], has_more: true, cursor: "p0" } }, "2/files/list_folder/continue": () => ({ json: { entries: [], has_more: true, cursor: "p" + (++m % 3) } }) }));
  await assert.rejects(() => mk(g).listTree("/cb"), (e) => e.exitCode === 3);
});

test("fix5: the root folder's own entry is skipped in listTree and changes", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [folder("id:r", "/CB"), file("id:1", "/CB/a.pdf", "h")], has_more: false, cursor: "c" } },
    "2/files/list_folder/continue": { json: { entries: [folder("id:r", "/CB"), file("id:2", "/CB/b.pdf", "h")], has_more: false, cursor: "d" } } }));
  const r = await mk(f).listTree("/cb");
  assert.strictEqual(r.folders.length, 0); assert.deepStrictEqual(r.files[0].parents, ["/cb"]);
  const c = await mk(f).changes("x", "c");
  assert.deepStrictEqual(c.changes.map((x) => x.fileId), ["id:2"]);
});

test("fix6: a final page that repeats the cursor with has_more false is fine", async () => {
  const f = fake(base({ "2/files/list_folder": { json: { entries: [file("id:1", "/CB/a.pdf", "h")], has_more: true, cursor: "same" } }, "2/files/list_folder/continue": { json: { entries: [file("id:2", "/CB/b.pdf", "h")], has_more: false, cursor: "same" } } }));
  assert.strictEqual((await mk(f).listTree("/cb")).files.length, 2);
});
