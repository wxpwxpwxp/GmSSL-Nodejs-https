"use strict";

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const targets = [
  "win32-ia32",
  "win32-x64",
  "win32-arm64",
  "linux-x64",
  "linux-arm64",
  "darwin-x64",
  "darwin-arm64",
];
const missing = targets.filter(
  (target) => !fs.existsSync(path.join(root, "prebuilds", target, "gmssl_tls.node")),
);

if (missing.length > 0) {
  throw new Error(`Missing native prebuilds: ${missing.join(", ")}.`);
}

console.log(`Verified prebuilds for ${targets.join(", ")}.`);
