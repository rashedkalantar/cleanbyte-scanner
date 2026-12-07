// Copies the shared browser modules into scanner/shared/, so this folder runs on its own (and can be published on
// its own for the client's IT). Run from anywhere: node scanner/scripts/copy-shared.js
// A test (test/shared.test.js) checks the copies are byte-identical to assets/js/.
"use strict";
const fs = require("fs");
const path = require("path");

const FILES = ["cbcrypto.js", "wordlist.js", "keyring.js", "records.js", "scanmodel.js", "scannermap.js"];
const from = path.join(__dirname, "..", "..", "assets", "js");
const to = path.join(__dirname, "..", "shared");

if (require.main === module) {
  fs.mkdirSync(to, { recursive: true });
  for (const f of FILES) fs.copyFileSync(path.join(from, f), path.join(to, f));
  console.log("Copied " + FILES.length + " shared files into scanner/shared/.");
}
module.exports = { FILES, from, to };
