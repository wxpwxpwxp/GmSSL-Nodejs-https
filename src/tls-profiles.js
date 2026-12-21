"use strict";

module.exports = Object.freeze({
  tlcp: Object.freeze({
    protocol: "TLCP 1.1",
    cipherSuite: "TLS_ECC_SM4_GCM_SM3",
    cipherSuites: Object.freeze([
      "TLS_ECC_SM4_GCM_SM3",
      "TLS_ECC_SM4_CBC_SM3",
      "TLS_ECDHE_SM4_GCM_SM3",
      "TLS_ECDHE_SM4_CBC_SM3",
    ]),
  }),
  tls12: Object.freeze({
    protocol: "TLS 1.2",
    cipherSuite: "TLS_ECC_SM4_GCM_SM3",
    cipherSuites: Object.freeze([
      "TLS_ECC_SM4_GCM_SM3",
      "TLS_ECC_SM4_CBC_SM3",
      "TLS_ECDHE_SM4_GCM_SM3",
      "TLS_ECDHE_SM4_CBC_SM3",
    ]),
  }),
  tls13: Object.freeze({
    protocol: "TLS 1.3",
    cipherSuite: "TLS_SM4_GCM_SM3",
    cipherSuites: Object.freeze([
      "TLS_ECC_SM4_GCM_SM3",
      "TLS_ECC_SM4_CBC_SM3",
      "TLS_SM4_GCM_SM3",
      "TLS_SM4_CCM_SM3",
    ]),
  }),
});
