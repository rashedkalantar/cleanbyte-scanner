"use strict";
// The copies in scanner/shared/ must be byte-identical to the dashboard's modules (assets/js/). Run
// node scanner/scripts/copy-shared.js after changing them. Skipped when the scanner folder is used on its own.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { FILES, from, to } = require("../scripts/copy-shared.js");

test("shared copies are byte-identical to assets/js", { skip: !fs.existsSync(from) }, () => {
  for (const f of FILES) assert.ok(fs.readFileSync(path.join(from, f)).equals(fs.readFileSync(path.join(to, f))), f + " differs: run node scanner/scripts/copy-shared.js");
});
