"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { prepareClientCredentials } = require("../src/client-credentials");

function pem(label) {
  return `-----BEGIN CERTIFICATE-----\n${label}\n-----END CERTIFICATE-----`;
}

test("combines separate TLCP signing and encryption certificates in dual-certificate order", async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-client-test-"));
  try {
    const signCert = path.join(directory, "sign.pem");
    const signKey = path.join(directory, "sign.key");
    const encCert = path.join(directory, "enc.pem");
    const encKey = path.join(directory, "enc.key");
    await fs.writeFile(signCert, `${pem("sign")}\n${pem("intermediate")}\n`);
    await fs.writeFile(encCert, `${pem("enc")}\n${pem("intermediate")}\n`);
    await fs.writeFile(signKey, "sign-key\n");
    await fs.writeFile(encKey, "enc-key\n");

    const prepared = prepareClientCredentials({
      clientSignCert: signCert,
      clientSignKey: signKey,
      clientEncCert: encCert,
      clientEncKey: encKey,
      clientKeyPass: "secret",
    });
    try {
      const combinedCert = await fs.readFile(prepared.options.clientCert, "ascii");
      const combinedKey = await fs.readFile(prepared.options.clientKey, "ascii");
      assert.equal(
        combinedCert,
        `${pem("sign")}\n${pem("enc")}\n${pem("intermediate")}\n`,
      );
      assert.equal(combinedKey, "sign-key\nenc-key\n");
      assert.equal(prepared.options.clientKeyPass, "secret");
    } finally {
      prepared.cleanup();
    }
    await assert.rejects(fs.access(prepared.options.clientCert), { code: "ENOENT" });
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("rejects ambiguous or incomplete client certificate options", () => {
  assert.throws(
    () =>
      prepareClientCredentials({
        clientCert: "chain.pem",
        clientKey: "keys.pem",
        clientSignCert: "sign.pem",
        clientSignKey: "sign.key",
        clientEncCert: "enc.pem",
        clientEncKey: "enc.key",
      }),
    /either clientCert\/clientKey or clientSignCert/,
  );
  assert.throws(
    () => prepareClientCredentials({ clientSignCert: "sign.pem" }),
    /clientSignKey must be provided/,
  );
});
