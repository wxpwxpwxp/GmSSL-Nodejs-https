"use strict";

const native = require("./native-loader").loadNativeAddon();
const { acquireCaBundle, clearCaCache } = require("./ca-certificates");
const { AxiosError, createAxiosInstance, isAxiosError } = require("./axios");

const PROFILES = Object.freeze({
  tlcp: Object.freeze({
    protocol: "TLCP 1.1",
    cipherSuite: "TLS_ECC_SM4_CBC_SM3",
  }),
  tls12: Object.freeze({
    protocol: "TLS 1.2",
    cipherSuite: "TLS_ECDHE_SM4_CBC_SM3",
  }),
  tls13: Object.freeze({
    protocol: "TLS 1.3",
    cipherSuite: "TLS_SM4_GCM_SM3",
  }),
});

function request(options) {
  if (options && typeof options === "object") {
    const hasCaCert = options.caCert !== undefined;
    const caDirectory =
      options.caDirectory !== undefined
        ? options.caDirectory
        : hasCaCert
          ? undefined
          : process.env.GMSSL_CA_DIR;

    if (hasCaCert && caDirectory !== undefined) {
      throw new TypeError("Specify either options.caCert or options.caDirectory, not both.");
    }

    if (caDirectory !== undefined) {
      return requestWithCaDirectory(options, caDirectory);
    }
  }

  return native.request(options);
}

async function requestWithCaDirectory(options, caDirectory) {
  const lease = await acquireCaBundle(caDirectory);
  try {
    return await native.request({ ...options, caCert: lease.bundle.caCert });
  } finally {
    lease.release();
  }
}

function create(config) {
  return createAxiosInstance(request, config);
}

const axios = create();

module.exports = {
  AxiosError,
  PROFILES,
  axios,
  clearCaCache,
  create,
  isAxiosError,
  request,
};
