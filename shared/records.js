/* CleanByte app: records rulebook (2026-12-06).
   Which files are possible records a company must keep (accounting, tax, VAT), for how long, and whether
   a file is protected from deleting. Pure functions: no network, no screen. Runs in the browser
   (window.CBRecords) and in the scanner in the client's own cloud (Node). */
(function (root) {
  "use strict";
  var TYPES = ["accounting", "tax", "vat", "personal", "none"];
  var DEFAULT_PERIODS = { accounting: 10, tax: 7, vat: 5 };
  // Compress is not here (task 7, 2026-12-09): the zip keeps every record, so records may be compressed; only delete is blocked.
  var DELETING = ["delete", "keepone"];
  var LABEL = { accounting: "Accounting", tax: "Tax", vat: "VAT", personal: "Personal data", none: "Not a record" };

  // Keyword table: one place to extend. Checked in this order, first type that matches wins
  // (VAT before tax, so "VAT return" is VAT; ID and CV words before accounting; employee and medical words only when
  // nothing else matches anywhere, ruling R27). Case-insensitive, whole words;
  // English words also match a plural ("invoices"); Arabic words also match with the article "ال".
  var KEYWORDS = [
    ["vat", ["vat", "value added tax", "ضريبة القيمة المضافة", "القيمة المضافة"]],
    ["tax", ["tax", "corporate tax", "tax return", "tax filing", "zakat", "ضريبة الشركات", "إقرار ضريبي", "اقرار ضريبي", "الإقرار الضريبي", "الاقرار الضريبي", "ضريبة"]],
    ["personal", ["cv", "resume", "curriculum vitae", "passport", "emirates id", "id card", "visa copy", "سيرة ذاتية", "جواز سفر", "جواز", "هوية", "بطاقة هوية", "الهوية الإماراتية", "الهوية الاماراتية"]],
    ["accounting", ["invoice", "receipt", "payroll", "salary", "ledger", "accounting", "accounts payable", "accounts receivable", "bookkeeping", "bank statement", "financial statement", "balance sheet", "general ledger", "purchase order", "contract", "agreement", "فاتورة", "فواتير", "إيصال", "ايصال", "إيصالات", "ايصالات", "رواتب", "راتب", "محاسبة", "دفتر الأستاذ", "كشف حساب", "قوائم مالية", "ميزانية", "عقد", "عقود", "اتفاقية"]],
    // Weak personal words (ruling R27): they often sit next to finance words ("Payroll / Employees", "Medical
    // invoice"), so they count only when no other word matches anywhere in the folder chain or the file name.
    ["personal", "weak", ["employee", "staff file", "medical", "sick leave", "sick note", "medical certificate", "health record", "موظف", "موظفين", "ملف موظف", "إجازة مرضية", "اجازة مرضية", "تقرير طبي", "طبي", "طبية", "شهادة طبية"]]
  ];

  function stripDiacritics(s) { return String(s || "").replace(/[ً-ْ]/g, ""); }
  function splitWords(s) {  // "VATReturn2023" -> "VAT Return 2023"
    return s.replace(/(\p{Ll})(\p{Lu})/gu, "$1 $2").replace(/(\p{Lu})(\p{Lu}\p{Ll})/gu, "$1 $2").replace(/(\p{L})(\p{N})/gu, "$1 $2").replace(/(\p{N})(\p{L})/gu, "$1 $2");
  }
  function normalise(s) { return " " + splitWords(stripDiacritics(s)).toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").replace(/\s+/g, " ").trim() + " "; }
  function esc(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

  var RULES = KEYWORDS.map(function (row) {
    var weak = row[1] === "weak", words = weak ? row[2] : row[1];
    return { type: row[0], weak: weak, res: words.map(function (t) {
      var n = normalise(t).trim(), arabic = /[؀-ۿ]/.test(n);
      return new RegExp(arabic ? " (?:ال)?" + esc(n) + " " : " " + esc(n) + "(?:s|es)? ", "u");
    }) };
  });

  // weak: false = every row except the weak words; true = the weak words only.
  function matchText(text, weak) {
    var n = normalise(text);
    for (var i = 0; i < RULES.length; i++) {
      if (!!RULES[i].weak !== !!weak) continue;
      for (var j = 0; j < RULES[i].res.length; j++) if (RULES[i].res[j].test(n)) return RULES[i].type;
    }
    return null;
  }

  // The root folder's name (first part of the path) is not matched. Nearest folder first; folders beat the file name.
  // folderGuess also returns depth: 0 = the file's own folder, 1 = its parent... (lines up with pids, nearest first).
  // Ruling R27: the other words are tried on the whole chain and the name first; weak words only when none matched.
  function folderOnly(file, weak) {
    var parts = String((file && file.path) || "").split(" / "); parts.shift();
    for (var i = parts.length - 1; i >= 0; i--) { var t = matchText(parts[i], weak); if (t) return { type: t, depth: parts.length - 1 - i }; }
    return null;
  }
  function folderGuess(file) {
    var fg = folderOnly(file, false); if (fg) return fg;
    return matchText(file && file.name, false) ? null : folderOnly(file, true);
  }
  function guess(file) {
    var fg = folderOnly(file, false); if (fg) return { type: fg.type, by: "folder" };
    var tn = matchText(file && file.name, false); if (tn) return { type: tn, by: "name" };
    fg = folderOnly(file, true); if (fg) return { type: fg.type, by: "folder" };
    tn = matchText(file && file.name, true);
    return tn ? { type: tn, by: "name" } : { type: null, by: null };
  }

  function periodOf(type, periods) {
    if (type === "personal") return 0;
    if (!type || type === "none") return -1;
    var p = periods && periods[type]; return typeof p === "number" ? p : DEFAULT_PERIODS[type];
  }

  // folderMap: {<folderId>: {type, by, at, admin, raise?}}. Rule R2 (amended): all ancestors are scanned.
  // raise (R11): types from Department Head entries on the same folder as an Admin entry; they only raise protection.
  // The nearest Admin entry sets the base type and wins outright over the guess (even "none"); without one the
  // guess is the base. Non-Admin entries anywhere in the chain can only raise protection: the type with the
  // longest keeping period wins; a non-Admin "none" is ignored. Entries with an unknown type are ignored.
  // Ruling R24: an Admin "none" covers the folder it is on, not guessed sub-folders below it: a folder-name guess
  // from a folder nearer to the file than that entry wins (unconfirmed). A nearer Admin entry still wins.
  function typeOf(file, folderMap, periods) {
    var ids = Array.isArray(file.pids) ? file.pids : (file.pid ? [file.pid] : []), base = null, baseAt = -1, entries = [];
    for (var i = 0; i < ids.length; i++) {
      var e = folderMap && folderMap[ids[i]];
      if (!e || TYPES.indexOf(e.type) < 0) continue;
      if (e.admin) { if (!base) { base = e; baseAt = i; } } else if (e.type !== "none") entries.push(e);
      // Ruling R11: a Department Head entry on a folder that also has an Admin entry rides along as e.raise.
      if (Array.isArray(e.raise)) e.raise.forEach(function (t) { if (t !== "none" && TYPES.indexOf(t) >= 0) entries.push({ type: t, admin: false }); });
    }
    var eff = base ? base.type : guess(file).type, confirmed = !!base;
    if (base && base.type === "none") { var fg = folderGuess(file); if (fg && fg.depth < baseAt) { eff = fg.type; confirmed = false; } }
    entries.forEach(function (e) {
      var pe = periodOf(e.type, periods), pc = periodOf(eff, periods);
      if (pe > pc || (pe === pc && !confirmed)) { eff = e.type; confirmed = true; }
    });
    return { type: eff, confirmed: confirmed };
  }

  // Milliseconds of 31 Dec 23:59:59 UTC of (year of last change + N). Infinity when the date is missing,
  // unparseable or in the future (treated as: keep, end date unknown). null for types with no period.
  function keepUntil(file, type, periods, now) {
    if (type !== "accounting" && type !== "tax" && type !== "vat") return null;
    now = now == null ? Date.now() : now;
    var t = Date.parse(file && file.modifiedTime);
    if (isNaN(t) || t > now) return Infinity;
    return Date.UTC(new Date(t).getUTCFullYear() + periodOf(type, periods), 11, 31, 23, 59, 59);
  }

  function isProtected(file, folderMap, periods, now) {
    now = now == null ? Date.now() : now;
    var r = typeOf(file, folderMap, periods), until = keepUntil(file, r.type, periods, now);
    return { protected: until !== null && now <= until, type: r.type, until: until, confirmed: r.confirmed };
  }

  function pastPeriodNote(type, periods) { return "Kept the required " + periodOf(type, periods) + " years"; }

  function recordLine(type, until) {
    var d = typeof until === "number" && isFinite(until) ? new Date(until) : null;
    var M = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    return "Record: " + (LABEL[type] || type) + (d ? ", keep until " + d.getUTCDate() + " " + M[d.getUTCMonth()] + " " + d.getUTCFullYear() : ", keep-until date unknown");
  }

  // True when the change gives less protection: to "none", or to a type with a shorter period (personal = 0).
  function isWeakening(oldType, newType, periods) {
    if (newType === "none") return oldType !== "none";
    return periodOf(newType, periods) < periodOf(oldType, periods);
  }

  // Input {<scope>: folderMap}. Output {<scope>: {<folderId>: {type, admin, raise?}}} without the entries no reader
  // honours (a non-Admin "none" with nothing raised). The scanner applies the same rule R2 through typeOf, so the flag is kept.
  function mergeForScanner(itemsByScope) {
    var out = {};
    Object.keys(itemsByScope || {}).forEach(function (scope) {
      var m = itemsByScope[scope] || {}, o = {};
      Object.keys(m).forEach(function (id) {
        var e = m[id], raised = e && Array.isArray(e.raise) && e.raise.length;
        if (!e || !(e.admin || e.type !== "none" || raised)) return;
        o[id] = { type: e.type, admin: !!e.admin };
        if (Array.isArray(e.raise) && e.raise.length) o[id].raise = e.raise.slice();
      });
      out[scope] = o;
    });
    return out;
  }

  // Approval guard (part 3, task 4): the last line of defence. ctx = {mapOf(file) -> folderMap, periods, now}.
  // Every file is checked again here; stored flags (prot, deleteBlocked) are never trusted. Slim scan records carry
  // "modified" instead of "modifiedTime". Non-deleting actions pass everything.
  function guardFiles(files, action, ctx) {
    var out = { allowed: [], blocked: [] }; ctx = ctx || {};
    if (DELETING.indexOf(action) < 0) { out.allowed = (files || []).slice(); return out; }
    (files || []).forEach(function (f) {
      var g = f.modifiedTime ? f : Object.assign({}, f, { modifiedTime: f.modified });
      var r = isProtected(g, (ctx.mapOf && ctx.mapOf(f)) || {}, ctx.periods, ctx.now);
      if (r.protected) out.blocked.push({ file: f, until: r.until, type: r.type }); else out.allowed.push(f);
    });
    return out;
  }


  var api = { TYPES: TYPES, DEFAULT_PERIODS: DEFAULT_PERIODS, DELETING: DELETING, guess: guess, typeOf: typeOf, keepUntil: keepUntil, isProtected: isProtected, pastPeriodNote: pastPeriodNote, recordLine: recordLine, isWeakening: isWeakening, mergeForScanner: mergeForScanner, guardFiles: guardFiles };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.CBRecords = api;
})(typeof window !== "undefined" ? window : globalThis);
