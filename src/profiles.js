"use strict";

const TLS_PROFILES = require("./tls-profiles");

const PROFILES = Object.freeze({
  tlcp: Object.freeze({
    command: "tlcp_server",
    cipherSuite: TLS_PROFILES.tlcp.cipherSuite,
    extraArgs: [],
    certificateNote: "TLCP requires signing and encryption certificates and private keys.",
  }),
  tls12: Object.freeze({
    command: "tls12_server",
    cipherSuite: TLS_PROFILES.tls12.cipherSuite,
    extraArgs: ["-supported_group", "sm2p256v1", "-sig_alg", "sm2sig_sm3"],
    certificateNote: "TLS 1.2 requires one server certificate and private key.",
  }),
  tls13: Object.freeze({
    command: "tls13_server",
    cipherSuite: TLS_PROFILES.tls13.cipherSuite,
    extraArgs: ["-supported_group", "sm2p256v1", "-sig_alg", "sm2sig_sm3"],
    certificateNote: "TLS 1.3 requires one server certificate and private key.",
  }),
});

function buildServerArgs(profileName, { port, cert, key, pass }) {
  const profile = PROFILES[profileName];
  if (!profile) {
    throw new Error(`Unknown profile "${profileName}". Choose tlcp, tls12, or tls13.`);
  }

  return [
    profile.command,
    "-port",
    String(port),
    "-cipher_suite",
    profile.cipherSuite,
    ...profile.extraArgs,
    "-cert",
    cert,
    "-key",
    key,
    ...(pass === undefined ? [] : ["-pass", pass]),
    "-www",
  ];
}

module.exports = { PROFILES, buildServerArgs };
