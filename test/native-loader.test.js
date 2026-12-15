"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs").promises;
const os = require("os");
const path = require("path");
const { resolveNativePath } = require("../src/native-loader");

test("prefers the prebuild matching the requested platform and architecture", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-loader-test-"));
  const prebuildPath = path.join(root, "prebuilds", "win32-ia32", "gmssl_tls.node");
  try {
    await fs.mkdir(path.dirname(prebuildPath), { recursive: true });
    await fs.writeFile(prebuildPath, "");
    await fs.mkdir(path.join(root, "build", "Release"), { recursive: true });
    await fs.writeFile(path.join(root, "build", "Release", "gmssl_tls.node"), "");

    assert.equal(resolveNativePath("win32", "ia32", root), prebuildPath);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("falls back to the local node-gyp build when no prebuild exists", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-loader-test-"));
  const localBuildPath = path.join(root, "build", "Release", "gmssl_tls.node");
  try {
    await fs.mkdir(path.dirname(localBuildPath), { recursive: true });
    await fs.writeFile(localBuildPath, "");

    assert.equal(resolveNativePath("linux", "arm64", root), localBuildPath);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("reports unsupported targets when no matching binary is available", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-loader-test-"));
  try {
    assert.throws(
      () => resolveNativePath("freebsd", "x64", root),
      /No GmSSL native binary for freebsd-x64/,
    );
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
