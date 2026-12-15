"use strict";

const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "..");
const platform = process.env.PREBUILD_PLATFORM || process.platform;
const arch = process.env.PREBUILD_ARCH || process.arch;
const target = `${platform}-${arch}`;
const supportedTargets = new Set([
  "win32-ia32",
  "win32-x64",
  "win32-arm64",
  "linux-x64",
  "linux-arm64",
  "darwin-x64",
  "darwin-arm64",
]);

if (!supportedTargets.has(target)) {
  throw new Error(`Unsupported prebuild target: ${target}.`);
}

const gmsslRoot = process.env.GMSSL_ROOT || "D:/GmSSL";
const gmsslBuildDir = process.env.GMSSL_BUILD_DIR || "D:/GmSSL/build64-static";
const nodeGypPath = require.resolve("node-gyp/bin/node-gyp.js");
const nodeGypArgs = [
  nodeGypPath,
  "rebuild",
  `--arch=${arch}`,
  "--",
  `-Dgmssl_root=${path.resolve(gmsslRoot).replace(/\\/g, "/")}`,
  `-Dgmssl_build_dir=${path.resolve(gmsslBuildDir).replace(/\\/g, "/")}`,
];
const build = spawnSync(process.execPath, nodeGypArgs, { cwd: root, stdio: "inherit" });
if (build.error) {
  throw build.error;
}
if (build.status !== 0) {
  process.exit(build.status || 1);
}

const binaryPath = path.join(root, "build", "Release", "gmssl_tls.node");
if (!fs.existsSync(binaryPath)) {
  throw new Error(`Native build did not produce ${binaryPath}.`);
}

const outputDirectory = path.join(root, "prebuilds", target);
fs.mkdirSync(outputDirectory, { recursive: true });
fs.copyFileSync(binaryPath, path.join(outputDirectory, "gmssl_tls.node"));
console.log(`Staged ${target} prebuild.`);
