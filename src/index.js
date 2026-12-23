"use strict";

const native = require("./native-loader").loadNativeAddon();
const { acquireCaBundle, clearCaCache } = require("./ca-certificates");
const { AxiosError, createAxiosInstance, isAxiosError } = require("./axios");
const PROFILES = require("./tls-profiles");
const { RequestDebugger } = require("./request-debugger");
const supportsConnectionPool = typeof native.clearConnectionPool === "function";

function request(options) {
  let caDirectory;
  if (options && typeof options === "object") {
    const hasCaCert = options.caCert !== undefined;
    caDirectory =
      options.caDirectory !== undefined
        ? options.caDirectory
        : hasCaCert
          ? undefined
          : process.env.GMSSL_CA_DIR;

    if (hasCaCert && caDirectory !== undefined) {
      throw new TypeError("Specify either options.caCert or options.caDirectory, not both.");
    }
    if (options.keepAlive === true && !supportsConnectionPool) {
      throw new Error(
        "options.keepAlive requires a native addon with connection pooling support; rebuild the addon.",
      );
    }
  }

  if (caDirectory !== undefined) {
    return requestWithCaDirectory(options, caDirectory);
  }
  return native.request(options);
}

request.supportsConnectionPool = supportsConnectionPool;

async function requestWithCaDirectory(options, caDirectory) {
  const lease = await acquireCaBundle(caDirectory);
  try {
    return await native.request({ ...options, caCert: lease.bundle.caCert });
  } finally {
    lease.release();
  }
}

function probe(options) {
  let caDirectory;
  if (options && typeof options === "object") {
    const hasCaCert = options.caCert !== undefined;
    caDirectory =
      options.caDirectory !== undefined
        ? options.caDirectory
        : hasCaCert
          ? undefined
          : process.env.GMSSL_CA_DIR;

    if (hasCaCert && caDirectory !== undefined) {
      throw new TypeError("Specify either options.caCert or options.caDirectory, not both.");
    }
  }

  if (caDirectory !== undefined) {
    return probeWithCaDirectory(options, caDirectory);
  }
  return native.probe(options);
}

async function probeWithCaDirectory(options, caDirectory) {
  const lease = await acquireCaBundle(caDirectory);
  try {
    return await native.probe({ ...options, caCert: lease.bundle.caCert });
  } finally {
    lease.release();
  }
}

function create(config) {
  return createAxiosInstance(request, config);
}

function clearConnectionPool() {
  if (supportsConnectionPool) {
    native.clearConnectionPool();
  }
}

const axios = create();

module.exports = {
  AxiosError,
  PROFILES,
  RequestDebugger,
  axios,
  clearCaCache,
  clearConnectionPool,
  create,
  isAxiosError,
  probe,
  request,
};
