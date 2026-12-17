"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { acquireCaBundle, createCaBundle } = require("../src/ca-certificates");
const { clearCaCache, request } = require("../src/index");

test("scans nested certificate files and combines their PEM certificates", async () => {
  const sourceDirectory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-ca-test-"));
  let bundle;
  try {
    const nestedDirectory = path.join(sourceDirectory, "nested");
    await fs.mkdir(nestedDirectory);
    await fs.writeFile(
      path.join(sourceDirectory, "root.PEM"),
      "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n",
    );
    await fs.writeFile(
      path.join(nestedDirectory, "intermediate.crt"),
      "-----BEGIN CERTIFICATE-----\nintermediate\n-----END CERTIFICATE-----\n",
    );
    await fs.writeFile(path.join(sourceDirectory, "ignored.txt"), "not a certificate");

    bundle = await createCaBundle(sourceDirectory);
    assert.equal(
      await fs.readFile(bundle.caCert, "ascii"),
      [
        "-----BEGIN CERTIFICATE-----",
        "intermediate",
        "-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----",
        "root",
        "-----END CERTIFICATE-----",
        "",
      ].join("\n"),
    );
  } finally {
    if (bundle) {
      await bundle.cleanup();
    }
    await fs.rm(sourceDirectory, { recursive: true, force: true });
  }
});

test("reports an empty trusted certificate directory", async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-ca-test-"));
  try {
    await assert.rejects(
      createCaBundle(directory),
      /No \.pem, \.crt, or \.cer trusted CA certificates/,
    );
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("reuses and explicitly clears the CA bundle cache", async () => {
  const sourceDirectory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-ca-test-"));
  try {
    await fs.writeFile(
      path.join(sourceDirectory, "root.pem"),
      "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n",
    );

    const firstLease = await acquireCaBundle(sourceDirectory);
    const secondLease = await acquireCaBundle(sourceDirectory);
    assert.equal(secondLease.bundle.caCert, firstLease.bundle.caCert);
    const cachedPath = firstLease.bundle.caCert;

    firstLease.release();
    secondLease.release();
    await clearCaCache();
    await assert.rejects(fs.access(cachedPath), { code: "ENOENT" });

    const rebuiltLease = await acquireCaBundle(sourceDirectory);
    assert.equal(rebuiltLease.bundle.caCert, cachedPath);
    await fs.access(rebuiltLease.bundle.caCert);
    rebuiltLease.release();
    await clearCaCache();
  } finally {
    await fs.rm(sourceDirectory, { recursive: true, force: true });
  }
});

test("waits for active requests before clearing the CA bundle cache", async () => {
  const sourceDirectory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-ca-test-"));
  try {
    await fs.writeFile(
      path.join(sourceDirectory, "root.pem"),
      "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n",
    );
    const lease = await acquireCaBundle(sourceDirectory);
    const cachedPath = lease.bundle.caCert;
    const clearPromise = clearCaCache();

    await new Promise((resolve) => setImmediate(resolve));
    await fs.access(cachedPath);
    lease.release();
    await clearPromise;
    await assert.rejects(fs.access(cachedPath), { code: "ENOENT" });
  } finally {
    await clearCaCache();
    await fs.rm(sourceDirectory, { recursive: true, force: true });
  }
});

test("uses GMSSL_CA_DIR as the default CA source", async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-ca-test-"));
  const previousDirectory = process.env.GMSSL_CA_DIR;
  try {
    await fs.writeFile(
      path.join(directory, "root.pem"),
      "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n",
    );
    process.env.GMSSL_CA_DIR = directory;

    const pendingRequest = request({});
    await assert.rejects(pendingRequest, /options\.profile must be tlcp, tls12, or tls13/);
  } finally {
    if (previousDirectory === undefined) {
      delete process.env.GMSSL_CA_DIR;
    } else {
      process.env.GMSSL_CA_DIR = previousDirectory;
    }
    await clearCaCache();
    await fs.rm(directory, { recursive: true, force: true });
  }
});
