"use strict";

const fs = require("fs");
const path = require("path");

const SUPPORTED_TARGETS = [
  "win32-ia32",
  "win32-x64",
  "win32-arm64",
  "linux-x64",
  "linux-arm64",
  "darwin-x64",
  "darwin-arm64",
];

function resolveNativePath(platform, arch, packageRoot) {
  const targetPlatform = platform || process.platform;
  const targetArch = arch || process.arch;
  const root = packageRoot || path.resolve(__dirname, "..");
  const prebuildPath = path.join(
    root,
    "prebuilds",
    `${targetPlatform}-${targetArch}`,
    "gmssl_tls.node",
  );
  if (fs.existsSync(prebuildPath)) {
    return prebuildPath;
  }

  const localBuildPath = path.join(root, "build", "Release", "gmssl_tls.node");
  if (fs.existsSync(localBuildPath)) {
    return localBuildPath;
  }

  throw new Error(
    `No GmSSL native binary for ${targetPlatform}-${targetArch}. ` +
      `Supported prebuilds: ${SUPPORTED_TARGETS.join(", ")}. ` +
      "Install the matching prebuild or build the addon from source.",
  );
}

function loadNativeAddon() {
  return require(resolveNativePath());
}

module.exports = { loadNativeAddon, resolveNativePath };
