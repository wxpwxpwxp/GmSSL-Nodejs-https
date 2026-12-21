"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { PROFILES, probe, request } = require("../src/index");

test("public profiles expose the required protocol and cipher suite names", () => {
  assert.deepEqual(PROFILES, {
    tlcp: {
      protocol: "TLCP 1.1",
      cipherSuite: "TLS_ECC_SM4_GCM_SM3",
      cipherSuites: [
        "TLS_ECC_SM4_GCM_SM3",
        "TLS_ECC_SM4_CBC_SM3",
        "TLS_ECDHE_SM4_GCM_SM3",
        "TLS_ECDHE_SM4_CBC_SM3",
      ],
    },
    tls12: {
      protocol: "TLS 1.2",
      cipherSuite: "TLS_ECC_SM4_GCM_SM3",
      cipherSuites: [
        "TLS_ECC_SM4_GCM_SM3",
        "TLS_ECC_SM4_CBC_SM3",
        "TLS_ECDHE_SM4_GCM_SM3",
        "TLS_ECDHE_SM4_CBC_SM3",
      ],
    },
    tls13: {
      protocol: "TLS 1.3",
      cipherSuite: "TLS_SM4_GCM_SM3",
      cipherSuites: [
        "TLS_ECC_SM4_GCM_SM3",
        "TLS_ECC_SM4_CBC_SM3",
        "TLS_SM4_GCM_SM3",
        "TLS_SM4_CCM_SM3",
      ],
    },
  });
});

test("TLS 1.3 exposes the SM4-CCM suite 0x00C7", () => {
  assert.ok(PROFILES.tls13.cipherSuites.includes("TLS_SM4_CCM_SM3"));
});

test("TLS 1.2 and TLS 1.3 include ECC SM4/GCM and SM4/CBC compatibility suites", () => {
  for (const profile of ["tls12", "tls13"]) {
    assert.ok(PROFILES[profile].cipherSuites.includes("TLS_ECC_SM4_GCM_SM3"));
    assert.ok(PROFILES[profile].cipherSuites.includes("TLS_ECC_SM4_CBC_SM3"));
  }
});

test("request validates options before starting native work", () => {
  assert.throws(() => request({}), /options\.profile must be tlcp, tls12, or tls13/);
  assert.throws(
    () =>
      request({
        profile: "tls12",
        host: "localhost",
        caCert: "ca.pem",
        data: "GET / HTTP/1.1\r\n\r\n",
        cipherSuites: ["TLS_NOT_A_SUITE"],
      }),
    /cipherSuites contains an unsupported cipher suite/,
  );
});

test("probe validates options before starting native work", () => {
  assert.throws(() => probe({}), /options\.host must be a non-empty hostname/);
  assert.throws(
    () => probe({ host: "localhost", caCert: "ca.pem", caDirectory: "./ca" }),
    /Specify either options\.caCert or options\.caDirectory, not both/,
  );
  assert.throws(
    () => probe({ host: "localhost", caCert: "ca.pem", cipherSuites: 123 }),
    /options\.cipherSuites must be a string or an array/,
  );
});
