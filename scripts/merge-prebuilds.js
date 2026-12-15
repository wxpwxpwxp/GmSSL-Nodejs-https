"use strict";

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const artifactRoot = path.join(root, "prebuild-artifacts");
const supportedTargets = new Set([
  "win32-ia32",
  "win32-x64",
  "win32-arm64",
  "linux-x64",
  "linux-arm64",
  "darwin-x64",
  "darwin-arm64",
]);

for (const artifactName of fs.readdirSync(artifactRoot)) {
  if (!artifactName.startsWith("prebuild-")) {
    continue;
  }
  const target = artifactName.slice("prebuild-".length);
  if (!supportedTargets.has(target)) {
    throw new Error(`Unexpected prebuild artifact: ${artifactName}.`);
  }

  const source = path.join(artifactRoot, artifactName, "gmssl_tls.node");
  if (!fs.existsSync(source)) {
    throw new Error(`Prebuild artifact ${artifactName} has no gmssl_tls.node.`);
  }

  const destinationDirectory = path.join(root, "prebuilds", target);
  fs.mkdirSync(destinationDirectory, { recursive: true });
  fs.copyFileSync(source, path.join(destinationDirectory, "gmssl_tls.node"));
}
