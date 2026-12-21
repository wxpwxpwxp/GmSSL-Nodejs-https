"use strict";

const native = require("./native-loader").loadNativeAddon();
const { acquireCaBundle, clearCaCache } = require("./ca-certificates");
const { AxiosError, createAxiosInstance, isAxiosError } = require("./axios");
const { prepareClientCredentials } = require("./client-credentials");
const PROFILES = require("./tls-profiles");
const { RequestDebugger } = require("./request-debugger");
const standardTls = require("./standard-tls");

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
  }

  const credentials = prepareClientCredentials(options);
  const effectiveOptions = credentials.options;
  let pending;
  try {
    pending = caDirectory !== undefined
      ? requestWithCaDirectory(effectiveOptions, caDirectory)
      : runRequestWithStandardFallback(effectiveOptions);
  } catch (error) {
    credentials.cleanup();
    throw error;
  }
  return Promise.resolve(pending).finally(credentials.cleanup);
}

function runRequestWithStandardFallback(options) {
  const nativePromise = native.request(options);
  return fallbackToStandardTls(nativePromise, options);
}

async function fallbackToStandardTls(nativePromise, options) {
  try {
    return await nativePromise;
  } catch (nativeError) {
    if (
      !options ||
      (options.profile !== "tls12" && options.profile !== "tls13")
    ) {
      throw nativeError;
    }
    try {
      return await standardTls.request({
        host: options.host,
        port: options.port,
        serverName: options.serverName,
        caCert: options.caCert,
        clientCert: options.clientCert,
        clientKey: options.clientKey,
        clientKeyPass: options.clientKeyPass,
        profile: options.profile,
        data: options.data,
        timeoutMs: options.timeoutMs,
      });
    } catch (standardError) {
      const nativeMessage =
        nativeError && nativeError.message ? nativeError.message : String(nativeError);
      const standardMessage =
        standardError && standardError.message
          ? standardError.message
          : String(standardError);
      throw new Error(
        `${nativeMessage} | Standard TLS fallback failed: ${standardMessage}`,
      );
    }
  }
}

async function requestWithCaDirectory(options, caDirectory) {
  const lease = await acquireCaBundle(caDirectory);
  try {
    const caOptions = { ...options, caCert: lease.bundle.caCert };
    return await fallbackToStandardTls(native.request(caOptions), caOptions);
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

  const credentials = prepareClientCredentials(options);
  const effectiveOptions = credentials.options;
  let pending;
  try {
    pending = caDirectory !== undefined
      ? probeWithCaDirectory(effectiveOptions, caDirectory)
      : runProbe(effectiveOptions);
  } catch (error) {
    credentials.cleanup();
    throw error;
  }
  return Promise.resolve(pending).finally(credentials.cleanup);
}

function runProbe(options) {
  const nativePromise = native.probe(options);
  const standardPromise = standardTls.probe(options);
  return Promise.all([nativePromise, standardPromise]).then(
    ([nativeResult, standardResult]) => mergeProbeResults(nativeResult, standardResult),
  );
}

async function probeWithCaDirectory(options, caDirectory) {
  const lease = await acquireCaBundle(caDirectory);
  try {
    const caOptions = { ...options, caCert: lease.bundle.caCert };
    const nativePromise = native.probe(caOptions);
    const standardPromise = standardTls.probe(caOptions);
    const [nativeResult, standardResult] = await Promise.all([
      nativePromise,
      standardPromise,
    ]);
    return mergeProbeResults(nativeResult, standardResult);
  } finally {
    lease.release();
  }
}

function mergeProbeResults(nativeResult, standardResult) {
  const protocols = [...nativeResult.protocols];
  const cipherSuites = [...nativeResult.cipherSuites];
  for (const protocol of standardResult.protocols) {
    if (!protocols.includes(protocol)) {
      protocols.push(protocol);
    }
  }
  for (const cipherSuite of standardResult.cipherSuites) {
    if (!cipherSuites.includes(cipherSuite)) {
      cipherSuites.push(cipherSuite);
    }
  }
  return {
    host: nativeResult.host,
    port: nativeResult.port,
    serverName: nativeResult.serverName,
    protocols,
    cipherSuites,
    attempts: [
      ...nativeResult.attempts.map((attempt) => ({ backend: "gmssl", ...attempt })),
      ...standardResult.attempts,
    ],
  };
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
