"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { RequestDebugger } = require("../src/request-debugger");

function parseEvents(lines) {
  return lines.map((line) => JSON.parse(line.slice("[GmSSL request debug] ".length)));
}

test("RequestDebugger logs safe request and CA diagnostics and returns the response", async () => {
  const caDirectory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-debug-ca-"));
  const secretCertificateText =
    "-----BEGIN CERTIFICATE-----\nnot-a-real-certificate\n-----END CERTIFICATE-----";
  await fs.writeFile(path.join(caDirectory, "root.cer"), secretCertificateText);
  await fs.writeFile(path.join(caDirectory, "signing.cer"), Buffer.from([0x30, 0x82, 0x01]));

  const lines = [];
  const response = {
    status: 200,
    protocol: "TLS 1.2",
    cipherSuite: "TLS_ECDHE_SM4_CBC_SM3",
    attemptedCipherSuites: ["TLS_ECDHE_SM4_GCM_SM3", "TLS_ECDHE_SM4_CBC_SM3"],
  };
  const client = {
    defaults: { profile: "tls12", timeout: 5000 },
    getUri(config) {
      return config.url;
    },
    async request() {
      return response;
    },
  };

  try {
    const debug = new RequestDebugger({
      client,
      logger: (line) => lines.push(line),
      checkTcp: false,
    });
    const result = await debug.request({
      url: "https://127.0.0.1/private/path?token=hidden",
      method: "post",
      serverName: "example.test",
      headers: { Authorization: "Bearer hidden", "X-Trace": "hidden" },
      data: "private body",
      caDirectory,
    });

    assert.equal(result, response);
    const output = lines.join("\n");
    assert.doesNotMatch(output, /hidden|not-a-real-certificate/);
    const events = parseEvents(lines);
    assert.deepEqual(events[0].request.candidateCipherSuites, [
      "TLS_ECC_SM4_GCM_SM3",
      "TLS_ECC_SM4_CBC_SM3",
      "TLS_ECDHE_SM4_GCM_SM3",
      "TLS_ECDHE_SM4_CBC_SM3",
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
      "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    ]);
    assert.equal(events[0].request.serverName, "example.test");
    assert.equal(events[0].request.target.queryParameterCount, 1);
    assert.equal(events[0].ca.files[0].pemCertificateCount, 1);
    assert.equal(events[0].ca.files[1].format, "DER-or-unrecognized");
    assert.ok(events[0].ca.warnings.some((warning) => warning.includes("Non-PEM")));
    assert.deepEqual(events.map((event) => event.event), [
      "request",
      "dns",
      "success",
    ]);
    assert.deepEqual(
      events[2].attemptedCipherSuites,
      ["TLS_ECDHE_SM4_GCM_SM3", "TLS_ECDHE_SM4_CBC_SM3"],
    );
  } finally {
    await fs.rm(caDirectory, { recursive: true, force: true });
  }
});

test("RequestDebugger logs failure details and rethrows the original error", async () => {
  const lines = [];
  const failure = Object.assign(new Error("gmssl tls handshake failed (error -1)"), {
    code: "ERR_NETWORK",
  });
  const client = {
    defaults: {},
    getUri(config) {
      return config.url;
    },
    async request() {
      throw failure;
    },
  };
  const debug = new RequestDebugger({
    client,
    logger: (line) => lines.push(line),
    checkTcp: false,
  });

  await assert.rejects(
    debug.request({ url: "https://127.0.0.1/" }),
    (error) => error === failure,
  );
  const events = parseEvents(lines);
  assert.equal(events[events.length - 1].event, "failure");
  assert.equal(events[events.length - 1].code, "ERR_NETWORK");
  assert.match(events[events.length - 1].message, /handshake failed/);
});
