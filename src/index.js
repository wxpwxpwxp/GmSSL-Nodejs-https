"use strict";

const native = require("./native-loader").loadNativeAddon();
const { acquireCaBundle, clearCaCache } = require("./ca-certificates");
const { AxiosError, createAxiosInstance, isAxiosError } = require("./axios");
const PROFILES = require("./tls-profiles");
const { RequestDebugger } = require("./request-debugger");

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

function probe(options) {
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
      return probeWithCaDirectory(options, caDirectory);
    }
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

const axios = create();

module.exports = {
  AxiosError,
  PROFILES,
  RequestDebugger,
  axios,
  clearCaCache,
  create,
  isAxiosError,
  probe,
  request,
};
