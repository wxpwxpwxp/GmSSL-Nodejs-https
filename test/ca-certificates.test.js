"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { createCaBundle } = require("../src/ca-certificates");
const { request } = require("../src/index");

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
    await fs.rm(directory, { recursive: true, force: true });
  }
});
