/* CleanByte app: shared scan model (2026-12-03).
   The rules that find waste (duplicates, leftovers, 3+ years, empty files, public links, large media),
   the split into department groups and 2,000-file chunks, and incremental updates.
   Pure functions: no network, no screen. Runs in the browser (window.CBScan) and in the scanner in the
   client's own cloud (Node). The rules are moved unchanged from live.js. */
(function (root) {
  "use strict";
  var RC = (typeof module !== "undefined" && module.exports) ? require("./records.js") : root.CBRecords;
  var ARCHIVE = "CleanByte Archive", CHUNK = 2000;  // 2,000 files: a sealed chunk stays under the server's 2 MB item cap
  // No limits (2026-12-10): a bucket is also split when its content passes CHUNK_BYTES of JSON (long names and paths),
  // so a sealed chunk (base64 and envelope, under 1.4 times) always fits the server's 2 MB item size.
  var CHUNK_BYTES = 1200000;
  var TEMP = /^~\$|\.tmp$|\.temp$|\.bak$|\.old$|^copy of |\(\d+\)(\.\w+)?$|[ _-](copy|old|backup)(\s*\d*)?\.\w+$/i;
  var MEDIA = /^(video|audio)\//;

  function relPath(path) { var p = String(path || "").split(" / "); p.shift(); return p.join("/"); }
  function topOf(f) { return relPath(f.path).split("/")[0] || ""; }
  // "CleanByte cold storage" (2026-12-09): files CleanByte moved to cheaper storage are dealt with too, like an archive.
  var COLD = "CleanByte cold storage";
  function isArchived(path) { var p = " / " + (path || "") + " / "; return p.indexOf(" / " + ARCHIVE + " / ") >= 0 || p.indexOf(" / " + COLD + " / ") >= 0; }
  function plural(n, w, pl) { return n + " " + (n === 1 ? w : pl || w + "s"); }

  /* The company's own archive folder (task 7, 2026-12-09). Archive and "Compress and archive" put files there.
     Folders are relative paths below the scanned folder ("Finance/Archive"); for Backblaze B2 they start with the
     connected prefix (opts.rootRel), which itself is never the archive. Pure: also run by the cloud scanner. */
  // What a person may choose per suggestion (the AI's pick first). "Compress and archive" is offered on every one
  // (task 7, 2026-12-09); for records only delete stays blocked (the zip keeps them).
  var CHOICES = {
    dup: ["keepone", "keeponearchive", "compress", "keep", "owner", "cold"],
    duprec: ["keeponearchive", "compress", "keep", "owner", "cold"],
    temp: ["delete", "archive", "compress", "keep", "owner"],
    old: ["archive", "delete", "compress", "keep", "owner", "cold"],
    personal: ["owner", "archive", "compress", "delete", "keep"],
    empty: ["delete", "compress", "keep"],
    large: ["archive", "delete", "compress", "keep", "owner", "cold"],
    public: ["unshare", "compress", "keep"]
  };
  var ARCH_NAME = /^(archive|archives|archived|old files|أرشيف)$/i;   // last part, spaces trimmed
  function under(dir, root) { return !root ? !!dir : dir.indexOf(root + "/") === 0; }
  // {folder: number of files in it and below} for every folder below the connected folder.
  // Review fix (task 7): a folder whose own name contains "/" cannot be named safely by a path (Google Drive allows it),
  // so it and everything below it are left out of the folder list and the archive search (slashFolders counts them).
  function rawSegs(path) { var p = String(path || "").split(" / "); p.shift(); return p.filter(function (x) { return x !== ""; }); }
  function folderCounts(files, rootRel) {
    var out = {}; rootRel = String(rootRel || "");
    (files || []).forEach(function (f) {
      var segs = rawSegs(f.path);
      for (var n = 1; n <= segs.length; n++) {
        if (segs[n - 1].indexOf("/") >= 0) break;
        var d = segs.slice(0, n).join("/"); if (under(d, rootRel)) out[d] = (out[d] || 0) + 1;
      }
    });
    return out;
  }
  function slashFolders(files) {
    var seen = {};
    (files || []).forEach(function (f) { var segs = rawSegs(f.path); for (var n = 0; n < segs.length; n++) if (segs[n].indexOf("/") >= 0) { seen[segs.slice(0, n + 1).join(" / ")] = true; break; } });
    return Object.keys(seen).length;
  }
  function folderList(files, opts) { return Object.keys(folderCounts(files, opts && opts.rootRel)).sort(); }
  // Every folder named like an archive: shallowest first, then the one with the most files.
  function archiveFolders(files, opts) {
    var c = folderCounts(files, opts && opts.rootRel);
    return Object.keys(c).filter(function (d) { return ARCH_NAME.test(d.split("/").pop().trim()); })
      .map(function (d) { return { dir: d, files: c[d] }; })
      .sort(function (a, b) { return a.dir.split("/").length - b.dir.split("/").length || b.files - a.files || (a.dir < b.dir ? -1 : a.dir > b.dir ? 1 : 0); });
  }
  // The company's archive folder (ruling 2026-12-09): an archive-named folder DIRECTLY in the scanned root (for B2,
  // directly below the prefix); on a tie the one with the most files. A deeper one ("Sales/CRM exports/Archive") is a
  // department's archive: listed in the picker, never the default. None at the top: a new "Archive" there.
  function archiveFolder(files, opts) {
    var rootRel = String((opts && opts.rootRel) || ""), top = (rootRel ? rootRel.split("/").length : 0) + 1;
    var f = archiveFolders(files, opts).filter(function (x) { return x.dir.split("/").length === top; })[0];
    return f ? { dir: f.dir, files: f.files, isNew: false } : { dir: (rootRel ? rootRel + "/" : "") + "Archive", files: 0, isNew: true };
  }
  // Is a file already archived? In the old "CleanByte Archive", in any archive-named folder, or one CleanByte
  // archived into a folder a person chose (opts.archivedKeys: {<stored id>: true}).
  function archivedTest(files, opts) {
    opts = opts || {};
    // Every archive-named folder counts: the company's at the top and a department's deeper down, plus the folder the
    // company chose as its archive (opts.archiveDir, the same for everyone). archivedKeys: {<stored file id>: true} for
    // files CleanByte archived or zipped into any other folder (review fix: by id, never by path and name).
    var dirs = archiveFolders(files, opts).map(function (x) { return x.dir; }), keys = opts.archivedKeys || {};
    // Review fixes 2: the chosen folder counts only when archive-named or new (no scanned file in it yet), so an
    // ordinary folder full of work files never hides them from suggestions.
    if (opts.archiveDir) {
      var ad = String(opts.archiveDir), used = files.some(function (f) { var r = relPath(f.path); return r === ad || r.indexOf(ad + "/") === 0; });
      if (ARCH_NAME.test(ad.split("/").pop().trim()) || !used) dirs.push(ad);
    }
    return function (f) {
      if (isArchived(f.path) || keys[f.id] === true) return true;
      var r = relPath(f.path);
      return dirs.some(function (dir) { return r === dir || r.indexOf(dir + "/") === 0; });
    };
  }

  // opts: {root:{name}, nFolders, ms, sameName, kept:{id:true}, keepPref, now, groupOf(file)->scope (optional)}
  function analyse(files, opts) {
    opts = opts || {};
    var root = opts.root || { name: "" }, nFolders = opts.nFolders || 0, ms = opts.ms || 0, sameName = opts.sameName;
    var now = opts.now || Date.now(), Y3 = 3 * 365.25 * 864e5, total = 0, groups = {}, cats = { duplicate: [], temp: [], old: [], large: [], empty: [] }, publicLinks = [];
    var kept = opts.kept || {}, keepPref = opts.keepPref || null, archived = { files: 0, bytes: 0 };
    var keptOf = {};  // id of a duplicate -> id of the copy that is kept
    var inArchive = archivedTest(files, { rootRel: opts.rootRel, archivedKeys: opts.archivedKeys, archiveDir: opts.archiveDir });
    // Records (2026-12-06): which files are possible records to keep. The department map that applies to a file is
    // opts.records.groupOf(file) if given (the scanner), else groupFor(file, opts.map) (the browser).
    var RECS = opts.records || {}, periods = RECS.periods || RC.DEFAULT_PERIODS, maps = RECS.maps || {};
    var prot = {}, recOf = {}, persSet = {}, noteOf = {};
    function isRecordType(t) { return t === "accounting" || t === "tax" || t === "vat"; }
    function scopeOf(f) { return RECS.groupOf ? RECS.groupOf(f) : groupFor(f, opts.map || {}); }
    function setRec(f, type, until, confirmed) { if (type && type !== "none") recOf[f.id] = { type: type, until: typeof until === "number" && isFinite(until) ? until : null, confirmed: !!confirmed }; }
    files.forEach(function (f) {
      f.bytes = +(f.size || 0); total += f.bytes;
      // Files in an archive folder were dealt with already: counted in storage, never suggested again.
      if (inArchive(f)) { f.archived = true; archived.files++; archived.bytes += f.bytes; return; }
      var rc = RC.isProtected(f, maps[scopeOf(f)] || {}, periods, now);
      setRec(f, rc.type, rc.until, rc.confirmed);
      if (rc.protected) prot[f.id] = true;
      else if (isRecordType(rc.type)) noteOf[f.id] = RC.pastPeriodNote(rc.type, periods);
      if (f.md5Checksum && f.bytes > 0) (groups[f.md5Checksum] = groups[f.md5Checksum] || []).push(f);
      if (!kept[f.id] && (f.permissions || []).some(function (p) { return p.type === "anyone"; })) publicLinks.push(f);
    });
    var flagged = {}, keepers = {}, recs = { duprec: [], oldrec: [] };
    // Files a person chose to Keep are never suggested again (until they undo that choice).
    // Personal data is never suggested for deletion: a personal file that would be a temp, empty or duplicate suggestion
    // goes to the "personal" plan instead (any age, still counted as waste).
    function flag(f, why, key, keep) { if (flagged[f.id] || kept[f.id]) return; if (recOf[f.id] && recOf[f.id].type === "personal" && (key === "duplicate" || key === "temp" || key === "empty" || key === "old")) { persSet[f.id] = true; key = "old"; } if (noteOf[f.id]) why += " \u00b7 " + noteOf[f.id]; flagged[f.id] = why; f.why = why; if (keep) f.keep = keep; cats[key].push(f); }
    // Protected files are listed apart: never in a delete-type plan, never counted as waste.
    function flagRec(f, why, key, keep) { if (flagged[f.id] || kept[f.id]) return; flagged[f.id] = why; f.why = why; if (keep) f.keep = keep; recs[key].push(f); }
    // 1. Exact duplicates: one copy is kept, the others are waste.
    Object.keys(groups).forEach(function (k) {
      var g = groups[k]; if (g.length < 2) return;
      // The original is the copy with a clean name (no "(1)", "copy", "~$"…), then the oldest, then the shortest name.
      g.sort(function (a, b) {
        // Copies made within the same hour (e.g. one upload) count as the same age.
        var age = Math.round((Date.parse(a.createdTime) - Date.parse(b.createdTime)) / 3600e3);
        var pref = keepPref ? (topOf(b) === keepPref) - (topOf(a) === keepPref) : 0;  // a learned skill: keep the copy in this folder
        return pref || (TEMP.test(a.name) - TEMP.test(b.name)) || age || (a.name.length - b.name.length);
      });
      keepers[g[0].id] = true; // the kept copy is never suggested for deletion (it can still be listed for review)
      // If any copy is a possible record to keep, every copy is protected and the group is only archived.
      var holder = g.filter(function (f) { return prot[f.id]; })[0];
      if (holder) g.forEach(function (f) { prot[f.id] = true; if (!recOf[f.id] || !recOf[f.id].type || !isRecordType(recOf[f.id].type)) { var ht = recOf[holder.id].type, ku = RC.keepUntil(f, ht, periods, now); recOf[f.id] = { type: ht, until: ku === Infinity ? null : ku, confirmed: recOf[holder.id].confirmed }; } });
      g.slice(1).forEach(function (f) { keptOf[f.id] = g[0]; (holder ? flagRec : flag)(f, "Exact duplicate of \"" + g[0].name + "\"", holder ? "duprec" : "duplicate", g[0].path + " / " + g[0].name); });
    });
    files.forEach(function (f) {
      if (f.archived) return;
      if (f.mimeType.indexOf("application/vnd.google-apps") === 0) return; // Google Docs etc. have no size
      var big = (MEDIA.test(f.mimeType) || /\.(zip|iso|dmg|mov|mp4)$/i.test(f.name)) && f.bytes > 20e6;
      if (keepers[f.id]) { if (big) flag(f, "Large media or archive", "large"); return; }
      if (f.bytes === 0) { if (!prot[f.id]) flag(f, "Empty file", "empty"); }
      else if (TEMP.test(f.name)) { if (!prot[f.id]) flag(f, "Temporary or leftover copy", "temp"); }
      else if (now - Date.parse(f.modifiedTime) > Y3 && (!f.viewedByMeTime || now - Date.parse(f.viewedByMeTime) > Y3)) {
        var r = recOf[f.id];
        if (prot[f.id]) flagRec(f, RC.recordLine(r.type, r.until == null ? Infinity : r.until), "oldrec");
        else { flag(f, "Not changed or opened in 3+ years", "old"); }
      }
      else if (big) flag(f, "Large media or archive", "large");
    });
    // Large media is listed for review, not counted as waste (big is not the same as unneeded).
    var waste = 0; Object.keys(cats).forEach(function (k) { if (k !== "large") cats[k].forEach(function (f) { waste += f.bytes; }); });
    var pct = total ? waste / total : 0;
    var score = Math.max(0, Math.min(100, Math.round(100 - pct * 120 - Math.min(20, publicLinks.length * 4) - Math.min(10, cats.empty.length))));
    var slim = function (f) { var o = { id: f.id, name: f.name, path: f.path, bytes: f.bytes, why: f.why || "", keep: f.keep || "", modified: f.modifiedTime, owner: f.owners && f.owners[0] ? f.owners[0].displayName : "", link: f.webViewLink || "", mime: f.mimeType, dp: f.dp || "", rev: f.rev || "",
      md5: f.md5Checksum || "", created: f.createdTime || "", viewed: f.viewedByMeTime || "", pub: (f.permissions || []).some(function (x) { return x.type === "anyone"; }) };
      if (Array.isArray(f.pids) && f.pids.length) { o.pids = f.pids; o.pid = f.pids[0]; } else if (f.pid) o.pid = f.pid;
      if (recOf[f.id]) o.rec = recOf[f.id];
      return o; };
    var wasteFiles = [].concat(cats.duplicate, cats.temp, cats.old, cats.large, cats.empty).sort(function (a, b) { return b.bytes - a.bytes; });
    publicLinks.forEach(function (f) { if (!f.why) f.why = "Shared with anyone who has the link"; });
    // Each plan: what the AI suggests (type) and the other actions a person may choose instead (choices).
    function plan(id, type, title, list, choices) { var fl = list.slice().sort(function (a, b) { return b.bytes - a.bytes; }); return { id: id, type: type, title: title, files: fl.map(slim), bytes: fl.reduce(function (t, f) { return t + f.bytes; }, 0), choices: choices, deleteBlocked: fl.filter(function (f) { return prot[f.id]; }).map(function (f) { return f.id; }) }; }
    var oldList = cats.old.filter(function (f) { return !persSet[f.id]; }).concat(recs.oldrec), persList = cats.old.filter(function (f) { return persSet[f.id]; });
    var plans = [
      plan("dup", "keepone", plural(cats.duplicate.length, "exact duplicate") + " (one copy of each is kept)", cats.duplicate, CHOICES.dup.slice()),
      plan("duprec", "keeponearchive", plural(recs.duprec.length, "copy", "copies") + " of records you must keep (one copy of each is kept, the others archived)", recs.duprec, CHOICES.duprec.slice()),
      plan("temp", "delete", plural(cats.temp.length, "temporary file") + " and leftover copies", cats.temp, CHOICES.temp.slice()),
      plan("old", "archive", plural(oldList.length, "file") + " not changed or opened in 3+ years", oldList, CHOICES.old.slice()),
      plan("personal", "owner", plural(persList.length, "personal data file") + " to check: are they still needed?", persList, CHOICES.personal.slice()),
      plan("empty", "delete", plural(cats.empty.length, "empty file"), cats.empty, CHOICES.empty.slice()),
      plan("large", "archive", plural(cats.large.length, "large media file") + " and archives", cats.large, CHOICES.large.slice()),
      plan("public", "unshare", plural(publicLinks.length, "file") + " shared with anyone who has the link", publicLinks, CHOICES.public.slice())
    ].filter(function (p) { return p.files.length; });
    // One flat list of findings (a file can be in "public" as well as another category).
    var findings = [];
    Object.keys(cats).forEach(function (k) {
      cats[k].forEach(function (f) { var o = { id: f.id, cat: k, why: f.why, keep: f.keep || "", bytes: f.bytes }; if (keptOf[f.id]) o.keptId = keptOf[f.id].id; if (persSet[f.id]) o.cat = "personal"; if (prot[f.id]) o.prot = true; findings.push(o); });
    });
    // Protected files: findings with their own category, never counted as waste.
    Object.keys(recs).forEach(function (k) {
      recs[k].forEach(function (f) { var o = { id: f.id, cat: k, why: f.why, keep: f.keep || "", bytes: f.bytes }; if (keptOf[f.id]) o.keptId = keptOf[f.id].id; o.prot = true; findings.push(o); });
    });
    publicLinks.forEach(function (f) { var o = { id: f.id, cat: "public", why: "Shared with anyone who has the link", keep: "", bytes: f.bytes }; if (prot[f.id]) o.prot = true; findings.push(o); });
    return {
      v: 3, when: now, folder: root.name, sameName: sameName, files: files.length, folders: nFolders, total: total, waste: waste, pct: pct, score: score, ms: ms, archived: archived,
      cats: Object.keys(cats).map(function (k) { return [k, cats[k].length, cats[k].reduce(function (t, f) { return t + f.bytes; }, 0)]; }),
      top: wasteFiles.slice(0, 40).map(slim), all: files.map(slim), publicLinks: publicLinks.slice(0, 20).map(slim), plans: plans,
      findings: findings, slim: slim
    };
  }

  // map = {owners: {email -> deptId}, left: [emails], sharedDriveIds?: [ids]}. Normalised once per map object.
  var normCache = typeof WeakMap !== "undefined" ? new WeakMap() : null;
  function norm(map) {
    var n = normCache && normCache.get(map); if (n) return n;
    n = { owners: {}, left: {}, drives: map.sharedDriveIds ? {} : null };
    Object.keys(map.owners || {}).forEach(function (k) { n.owners[k.toLowerCase()] = map.owners[k]; });
    (map.left || []).forEach(function (e) { n.left[String(e).toLowerCase()] = true; });
    if (n.drives) map.sharedDriveIds.forEach(function (d) { n.drives[d] = true; });
    if (normCache) normCache.set(map, n);
    return n;
  }
  // Any file in a shared drive goes to dept:shared. If map.sharedDriveIds is given, only those drives count;
  // a file whose driveId is not in that list is treated like any other file (grouped by its owner).
  function groupFor(file, map) {
    var n = norm(map || {});
    if (file.driveId && (!n.drives || n.drives[file.driveId])) return "dept:shared";
    var o = file.owners && file.owners[0], email = o && o.emailAddress ? String(o.emailAddress).toLowerCase() : "";
    if (email && n.left[email]) return "dept:former";
    return email && n.owners[email] ? "dept:" + n.owners[email] : "dept:unassigned";
  }

  function emptyTotals() { return { files: 0, bytes: 0, wasteFiles: 0, wasteBytes: 0 }; }
  // Stable home chunk: the first bits of a hash of the file id. A group starts with one bucket (""); a bucket
  // that grows past CHUNK files is split by the next bit, and only that bucket. Buckets never merge, so a
  // chunk keeps its id while files come and go.
  function hash(id) { var h = 0x811c9dc5; id = String(id); for (var i = 0; i < id.length; i++) { h ^= id.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
  function bitsOf(id) { var h = hash(id), s = ""; for (var i = 31; i >= 0; i--) s += (h >>> i) & 1; return s; }
  function bucketOf(bits, leaves) { for (var l = 0; l <= 32; l++) if (leaves[bits.slice(0, l)]) return bits.slice(0, l); return ""; }
  function chunkId(prefix) { return "b:" + prefix; }
  // Round 3 review: chunk names have at most 31 bits, the same rule as the server (migration 0032, b:[01]{0,31}).
  var MAX_BITS = 31;
  function isRecordType(t) { return t === "accounting" || t === "tax" || t === "vat"; }
  function nearKey(name) {
    // The extension stays in the key: "Report.docx" and "Report.pdf" are different files, "Report final.docx" and "Report final2.docx" are versions.
    var full = String(name || "").toLowerCase(), m = /(\.[^.\s]{1,8})$/.exec(full), ext = m ? m[1] : "", n = (m ? full.slice(0, -ext.length) : full).trim(), prev;
    do { prev = n; n = n.replace(/[\s_-]*(\(\d+\)|final\d*|v\d+|copy)$/, "").trim(); } while (n !== prev);
    return n + ext;
  }
  var GENERIC = "Exact duplicate of a file in another group";

  // files: raw files (after analyse); findings: analyse().findings; leaves (optional): {scope: [prefixes]} from an earlier split.
  // Returns {scope: {chunks: [{n, files, findings}], totals, leaves}}, chunk ids "b:<bits>", at most CHUNK (2,000) files each.
  function split(files, findings, map, slim, leavesIn) {
    var scopes = {}, fin = {}, groupOf = {}, byId = {};
    files.forEach(function (f) { byId[f.id] = f; groupOf[f.id] = groupFor(f, map); });
    findings.forEach(function (x) { fin[x.id] = fin[x.id] || []; fin[x.id].push(x); });
    var lists = {};
    files.forEach(function (f) { (lists[groupOf[f.id]] = lists[groupOf[f.id]] || []).push(f); });
    Object.keys(lists).forEach(function (g) {
      var leaves = {}, order = (leavesIn && leavesIn[g]) || [""], totals = emptyTotals(), buckets = {};
      var exact = {}, pubIds = {}, near = {}, au = { files: 0, findable: 0, findableKnown: 0, finalVersionBad: 0, publicLinks: 0, owned: 0, records: { possible: 0, confirmed: 0 } };
      var real = /^dept:/.test(g) && g !== "dept:former" && g !== "dept:unassigned";
      order.forEach(function (p) { leaves[p] = true; });
      lists[g].forEach(function (f) {
        f.__bits = bitsOf(f.id);
        f.__sz = JSON.stringify(slim ? slim(f) : f).length + 2 + (fin[f.id] || []).reduce(function (t, x) { return t + JSON.stringify(x).length + 64; }, 0);
      });
      var again = true;
      while (again) {
        again = false; buckets = {};
        var size = {};
        lists[g].forEach(function (f) { var p = bucketOf(f.__bits, leaves); (buckets[p] = buckets[p] || []).push(f); size[p] = (size[p] || 0) + f.__sz; });
        Object.keys(buckets).forEach(function (p) {
          if ((buckets[p].length > CHUNK || (size[p] > CHUNK_BYTES && buckets[p].length > 1)) && p.length < MAX_BITS) { delete leaves[p]; leaves[p + "0"] = true; leaves[p + "1"] = true; again = true; }
        });
      }
      var chunks = [];
      Object.keys(buckets).sort().forEach(function (p) {
        var fs = [], fn = [];
        buckets[p].sort(function (a, b) { return a.id < b.id ? -1 : a.id > b.id ? 1 : 0; }).forEach(function (f) {
          var mine = fin[f.id] || [], cross = false;
          mine.forEach(function (x) {
            var item = { id: x.id, cat: x.cat, why: x.why, keep: x.keep, bytes: x.bytes }; if (x.prot) item.prot = true;
            if (x.keptId) {
              item.keptId = x.keptId;
              var k = byId[x.keptId];
              if (k && groupOf[k.id] !== g) { cross = true; item.keptInOtherGroup = true; item.why = GENERIC; item.keep = ""; }
            }
            fn.push(item);
            if (x.cat !== "large" && x.cat !== "public" && x.cat !== "duprec" && x.cat !== "oldrec") { totals.wasteFiles++; totals.wasteBytes += x.bytes; }
            if (x.cat === "duplicate" || x.cat === "duprec") exact[x.id] = true;
            if (x.cat === "public") pubIds[x.id] = true;
          });
          var rec = slim ? slim(f) : Object.assign({}, f);
          // The record is built after the group is known: nothing about a kept copy in another group is copied in.
          if (cross) { rec.why = GENERIC; rec.keep = ""; }
          delete rec.__bits; delete rec.__sz;
          fs.push(rec); totals.files++; totals.bytes += +f.bytes || 0;
          au.files++; if (real) au.owned++;
          var pids = rec.pids || f.pids || [], depth = String(rec.path != null ? rec.path : f.path || "").split(" / ").length;
          if (pids.length) au.findableKnown++;
          if (pids.length >= 2 && depth <= 8 && !TEMP.test(f.name || rec.name || "")) au.findable++;
          if (rec.rec && isRecordType(rec.rec.type)) { au.records.possible++; if (rec.rec.confirmed) au.records.confirmed++; }
          var nkey = (pids[0] || f.pid || rec.pid || String(rec.path || f.path || "")) + "|" + nearKey(f.name || rec.name);
          (near[nkey] = near[nkey] || []).push(f.id);
        });
        chunks.push({ n: chunkId(p), files: fs, findings: fn });
      });
      lists[g].forEach(function (f) { delete f.__bits; delete f.__sz; });
      // Final versions: exact duplicates plus near-duplicate versions (same folder, same name apart from "final", "v2", "(1)", "copy").
      var bad = {}; Object.keys(exact).forEach(function (id) { bad[id] = true; });
      Object.keys(near).forEach(function (k) {
        var m = near[k].slice().sort(); if (m.length < 2) return;
        var keep = m.filter(function (id) { return !bad[id]; })[0] || m[0];
        m.forEach(function (id) { if (id !== keep) bad[id] = true; });
      });
      au.finalVersionBad = Object.keys(bad).length; au.publicLinks = Object.keys(pubIds).length;
      totals.audit = au;
      scopes[g] = { chunks: chunks, totals: totals, leaves: Object.keys(leaves).sort() };
    });
    return scopes;
  }

  var WORK = ["bytes", "why", "keep", "archived", "__bits", "__sz"];
  function clean(f) { var o = {}; Object.keys(f).forEach(function (k) { if (WORK.indexOf(k) < 0) o[k] = f[k]; }); return o; }
  function leavesOf(scopes) { var l = {}; Object.keys(scopes || {}).forEach(function (g) { l[g] = scopes[g].leaves; }); return l; }

  // The whole picture from raw files: {files:{id:file}, map, opts, scopes}. The caller's files are copied, never changed.
  function build(files, map, opts, leaves) {
    var own = files.map(clean), res = analyse(own.map(function (f) { return Object.assign({}, f); }), Object.assign({}, opts, { map: map || {} })), st = { files: {}, map: map || {}, opts: opts || {} };
    own.forEach(function (f) { st.files[f.id] = f; });
    // analyse() filled bytes/why on its own copies; give split those copies' results via the slim records.
    var worked = {}; res.all.forEach(function (r) { worked[r.id] = r; });
    var forSplit = own.map(function (f) { return Object.assign({ bytes: worked[f.id].bytes }, f); });
    st.scopes = split(forSplit, res.findings, map || {}, function (f) { var r = Object.assign({}, worked[f.id]); return r; }, leaves);
    return st;
  }

  function sig(c) { return JSON.stringify(c); }
  // changes: [{type:"upsert", file} | {type:"remove", id}].
  // Returns {state, changedScopes: {scope: {changed:[chunk ids to rewrite], removed:[chunk ids to delete]}}, removedScopes:[scopes that no longer exist]}.
  // Note: this re-analyses every file in the state (cost grows with the total number of files; accepted for now).
  // Only chunks whose content differs are listed; chunk ids are stable, so one change normally touches one chunk.
  function applyChanges(state, changes) {
    var files = {}; Object.keys(state.files).forEach(function (id) { files[id] = state.files[id]; });
    (changes || []).forEach(function (c) { if (c.type === "upsert" && c.file) files[c.file.id] = c.file; else if (c.type === "remove") delete files[c.id]; });
    var next = build(Object.keys(files).map(function (id) { return files[id]; }), state.map, state.opts, leavesOf(state.scopes)), changedScopes = {}, removedScopes = [];
    function ids(arr) { var m = {}; (arr || []).forEach(function (c) { m[c.n] = sig(c); }); return m; }
    var all = {}; Object.keys(state.scopes).concat(Object.keys(next.scopes)).forEach(function (g) { all[g] = true; });
    Object.keys(all).forEach(function (g) {
      var a = ids((state.scopes[g] || {}).chunks), b = ids((next.scopes[g] || {}).chunks), ch = [], rm = [];
      Object.keys(b).forEach(function (n) { if (a[n] !== b[n]) ch.push(n); });
      Object.keys(a).forEach(function (n) { if (!(n in b)) rm.push(n); });
      if (!next.scopes[g]) removedScopes.push(g);
      if (ch.length || rm.length) changedScopes[g] = { changed: ch.sort(), removed: rm.sort() };
    });
    return { state: next, changedScopes: changedScopes, removedScopes: removedScopes };
  }

  // Counts only (no names): safe to share with the server.
  function statusOf(scopes, checkedAt) {
    var groups = {};
    Object.keys(scopes).forEach(function (g) { var t = scopes[g].totals; groups[g] = { files: t.files, bytes: t.bytes, wasteFiles: t.wasteFiles, wasteBytes: t.wasteBytes };
      if (t.audit) groups[g].audit = Object.assign({}, t.audit, { records: Object.assign({}, t.audit.records) }); });
    return { checkedAt: checkedAt || Date.now(), groups: groups };
  }

  // The four measured drivers (2 to 5) of the Audit Readiness Score, each 0 to 100, from one group's audit totals.
  function driversOf(a) {
    a = a || {}; var n = +a.files || 0; if (!n) return { findable: 100, finalVersion: 100, access: 100, owner: 100 };
    // findable is measured only on files whose folders are known; null = not checked yet (old saves, scanner before pids).
    var known = a.findableKnown === undefined ? n : +a.findableKnown || 0;
    var cl = function (x) { return Math.max(0, Math.min(100, x)); };
    return { findable: known ? cl(Math.round(100 * (a.findable || 0) / known)) : null, finalVersion: cl(Math.round(100 - 100 * (a.finalVersionBad || 0) / n)), access: cl(100 - 4 * (a.publicLinks || 0)), owner: cl(Math.round(100 * (a.owned || 0) / n)) };
  }

  var api = { slashFolders: slashFolders, CHOICES: CHOICES, archiveFolder: archiveFolder, archiveFolders: archiveFolders, archivedTest: archivedTest, folderList: folderList, ARCH_NAME: ARCH_NAME, driversOf: driversOf, analyse: analyse, groupFor: groupFor, split: split, build: build, applyChanges: applyChanges, statusOf: statusOf, CHUNK: CHUNK, CHUNK_BYTES: CHUNK_BYTES, MAX_BITS: MAX_BITS, TEMP: TEMP };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.CBScan = api;
})(typeof window !== "undefined" ? window : this);
