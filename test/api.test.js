"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { PROFILES, request } = require("../src/index");

test("public profiles expose the required protocol and cipher suite names", () => {
  assert.deepEqual(PROFILES, {
    tlcp: {
      protocol: "TLCP 1.1",
      cipherSuite: "TLS_ECC_SM4_CBC_SM3",
    },
    tls12: {
      protocol: "TLS 1.2",
      cipherSuite: "TLS_ECDHE_SM4_CBC_SM3",
    },
    tls13: {
      protocol: "TLS 1.3",
      cipherSuite: "TLS_SM4_GCM_SM3",
    },
  });
});

test("request validates options before starting native work", () => {
  assert.throws(() => request({}), /options\.profile must be tlcp, tls12, or tls13/);
});
