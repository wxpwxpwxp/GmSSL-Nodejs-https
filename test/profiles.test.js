"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { PROFILES, buildServerArgs } = require("../src/profiles");
const { parseOptions } = require("../src/server");

test("each profile selects its required GmSSL protocol and cipher suite", () => {
  assert.deepEqual(buildServerArgs("tlcp", { port: 8443, cert: "cert.pem", key: "key.pem" }), [
    "tlcp_server",
    "-port",
    "8443",
    "-cipher_suite",
    "TLS_ECC_SM4_CBC_SM3",
    "-cert",
    "cert.pem",
    "-key",
    "key.pem",
    "-www",
  ]);
  assert.deepEqual(buildServerArgs("tls12", { port: 8443, cert: "cert.pem", key: "key.pem" }), [
    "tls12_server",
    "-port",
    "8443",
    "-cipher_suite",
    "TLS_ECDHE_SM4_CBC_SM3",
    "-supported_group",
    "sm2p256v1",
    "-sig_alg",
    "sm2sig_sm3",
    "-cert",
    "cert.pem",
    "-key",
    "key.pem",
    "-www",
  ]);
  assert.deepEqual(buildServerArgs("tls13", { port: 8443, cert: "cert.pem", key: "key.pem" }), [
    "tls13_server",
    "-port",
    "8443",
    "-cipher_suite",
    "TLS_SM4_GCM_SM3",
    "-supported_group",
    "sm2p256v1",
    "-sig_alg",
    "sm2sig_sm3",
    "-cert",
    "cert.pem",
    "-key",
    "key.pem",
    "-www",
  ]);
});

test("rejects unknown profiles and invalid ports", () => {
  assert.throws(
    () => buildServerArgs("unknown", { port: 8443, cert: "cert.pem", key: "key.pem" }),
    /Unknown profile/,
  );
  assert.throws(
    () => parseOptions(["--profile", "tls13", "--cert", "cert.pem", "--key", "key.pem", "--port", "0"]),
    /between 1 and 65535/,
  );
  assert.throws(
    () => parseOptions(["--profile", "tls13", "--cert", "cert.pem", "--key", "key.pem", "--port", "1.5"]),
    /between 1 and 65535/,
  );
});

test("profiles cover the three required protocols", () => {
  assert.deepEqual(Object.keys(PROFILES), ["tlcp", "tls12", "tls13"]);
});

test("forwards a private-key password to the GmSSL server", () => {
  assert.deepEqual(
    buildServerArgs("tls12", {
      port: 8443,
      cert: "cert.pem",
      key: "key.pem",
      pass: "test-password",
    }),
    [
      "tls12_server",
      "-port",
      "8443",
      "-cipher_suite",
      "TLS_ECDHE_SM4_CBC_SM3",
      "-supported_group",
      "sm2p256v1",
      "-sig_alg",
      "sm2sig_sm3",
      "-cert",
      "cert.pem",
      "-key",
      "key.pem",
      "-pass",
      "test-password",
      "-www",
    ],
  );
});
