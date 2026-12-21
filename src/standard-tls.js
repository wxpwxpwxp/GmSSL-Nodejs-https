"use strict";

const fs = require("fs").promises;
const net = require("net");
const tls = require("tls");

const MAX_REQUEST_BYTES = 16 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 10000;
const MAX_TIMEOUT_MS = 120000;

const STANDARD_SUITES = Object.freeze({
  tls13: Object.freeze([
    ["TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"],
    ["TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384"],
    ["TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256"],
    ["TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256"],
    ["TLS_AES_128_CCM_8_SHA256", "TLS_AES_128_CCM_8_SHA256"],
  ]),
  tls12: Object.freeze([
    ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256"],
    ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256"],
    ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384"],
    ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384"],
    ["TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305"],
    ["TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305"],
    ["TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256"],
    ["TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384"],
    ["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256"],
    ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256"],
    ["TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384"],
    ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384"],
    ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE-RSA-AES128-SHA256"],
    ["TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE-RSA-AES256-SHA256"],
    ["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA"],
    ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA"],
    ["TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA"],
    ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA"],
    ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA"],
    ["TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA"],
    ["TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256"],
    ["TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384"],
    ["TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-SHA256"],
    ["TLS_RSA_WITH_AES_256_CBC_SHA256", "AES256-SHA256"],
    ["TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA"],
    ["TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA"],
    ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA"],
  ]),
  tls11: Object.freeze([
    ["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA"],
    ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA"],
    ["TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA"],
    ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA"],
    ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA"],
    ["TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA"],
    ["TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA"],
    ["TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA"],
    ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA"],
  ]),
  tls10: Object.freeze([
    ["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA"],
    ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA"],
    ["TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA"],
    ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA"],
    ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA"],
    ["TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA"],
    ["TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA"],
    ["TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA"],
    ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA"],
  ]),
});

const STANDARD_PROFILES = Object.freeze({
  tls13: Object.freeze({ protocol: "TLS 1.3", version: "TLSv1.3" }),
  tls12: Object.freeze({ protocol: "TLS 1.2", version: "TLSv1.2" }),
  tls11: Object.freeze({ protocol: "TLS 1.1", version: "TLSv1.1" }),
  tls10: Object.freeze({ protocol: "TLS 1.0", version: "TLSv1" }),
});

const PROFILE_ORDER = Object.freeze(["tls13", "tls12", "tls11", "tls10"]);
const AVAILABLE_CIPHERS = new Set(
  tls.getCiphers().map((cipher) => cipher.toLowerCase()),
);
const CANONICAL_BY_OPENSSL_NAME = new Map();

for (const suites of Object.values(STANDARD_SUITES)) {
  for (const [canonical, opensslName] of suites) {
    CANONICAL_BY_OPENSSL_NAME.set(opensslName.toLowerCase(), canonical);
  }
}

function firstDefined(...values) {
  return values.find((value) => value !== undefined);
}

function normalizeProtocol(version) {
  switch (version) {
    case "TLSv1":
      return "TLS 1.0";
    case "TLSv1.1":
      return "TLS 1.1";
    case "TLSv1.2":
      return "TLS 1.2";
    case "TLSv1.3":
      return "TLS 1.3";
    default:
      return version || "unknown";
  }
}

function canonicalCipherName(name) {
  if (!name) {
    return "unknown";
  }
  return CANONICAL_BY_OPENSSL_NAME.get(name.toLowerCase()) || name;
}

function getSuites(profile) {
  return (STANDARD_SUITES[profile] || [])
    .filter(([, opensslName]) => AVAILABLE_CIPHERS.has(opensslName.toLowerCase()))
    .map(([name, opensslName]) => ({ name, opensslName }));
}

function validateOptions(options) {
  if (!options || typeof options !== "object") {
    throw new TypeError("options must be an object.");
  }
  if (typeof options.host !== "string" || options.host.length === 0) {
    throw new TypeError("options.host must be a non-empty hostname or IP address.");
  }
  const port = firstDefined(options.port, 443);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new TypeError("options.port must be an integer between 1 and 65535.");
  }
  const timeoutMs = firstDefined(options.timeoutMs, DEFAULT_TIMEOUT_MS);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new TypeError("options.timeoutMs must be an integer between 1 and 120000.");
  }
  const serverName = firstDefined(options.serverName, options.host);
  if (typeof serverName !== "string" || serverName.length === 0) {
    throw new TypeError("options.serverName must be a non-empty string when provided.");
  }
  if (typeof options.caCert !== "string" || options.caCert.length === 0) {
    throw new TypeError("options.caCert must be a readable PEM trust certificate path.");
  }
  if (
    (options.clientCert === undefined) !== (options.clientKey === undefined) ||
    (options.clientCert !== undefined &&
      (typeof options.clientCert !== "string" ||
        options.clientCert.length === 0 ||
        typeof options.clientKey !== "string" ||
        options.clientKey.length === 0))
  ) {
    throw new TypeError(
      "options.clientCert and options.clientKey must be non-empty paths when provided.",
    );
  }
  if (
    options.clientKeyPass !== undefined &&
    typeof options.clientKeyPass !== "string"
  ) {
    throw new TypeError("options.clientKeyPass must be a string when provided.");
  }
  return {
    host: options.host,
    port,
    timeoutMs,
    serverName,
    caCert: options.caCert,
    clientCert: options.clientCert,
    clientKey: options.clientKey,
    clientKeyPass: options.clientKeyPass,
  };
}

function remainingMilliseconds(deadline) {
  return deadline - Date.now();
}

function openTlsSocket(options, version, suite, timeoutMs, caData, clientIdentity) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const connectOptions = {
      host: options.host,
      port: options.port,
      ca: caData,
      servername: net.isIP(options.serverName) ? undefined : options.serverName,
      rejectUnauthorized: true,
      minVersion: version,
      maxVersion: version,
      ALPNProtocols: ["http/1.1"],
      ciphers:
        version === STANDARD_PROFILES.tls13.version
          ? suite.opensslName
          : `${suite.opensslName}:@SECLEVEL=0`,
    };
    if (clientIdentity) {
      connectOptions.cert = clientIdentity.cert;
      connectOptions.key = clientIdentity.key;
      if (clientIdentity.passphrase !== undefined) {
        connectOptions.passphrase = clientIdentity.passphrase;
      }
    }
    const socket = tls.connect(connectOptions);

    const timer = setTimeout(() => {
      fail(new Error("TLS operation timed out."));
    }, Math.max(1, timeoutMs));

    function cleanup() {
      clearTimeout(timer);
      socket.removeListener("secureConnect", onSecureConnect);
      socket.removeListener("error", onError);
    }

    function fail(error) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      socket.destroy();
      reject(error);
    }

    function onError(error) {
      fail(error);
    }

    function onSecureConnect() {
      if (settled) {
        return;
      }
      if (!socket.authorized) {
        fail(new Error(socket.authorizationError || "TLS certificate verification failed."));
        return;
      }
      settled = true;
      cleanup();
      resolve(socket);
    }

    socket.once("secureConnect", onSecureConnect);
    socket.once("error", onError);
    socket.once("close", () => {
      if (!settled) {
        fail(new Error("TLS peer closed the connection during the handshake."));
      }
    });
  });
}

function socketDetails(socket, profile, suite) {
  return {
    protocol: normalizeProtocol(socket.getProtocol()) || STANDARD_PROFILES[profile].protocol,
    cipherSuite: canonicalCipherName(
      socket.getCipher() && socket.getCipher().name,
    ) || suite.name,
  };
}

async function probeSuite(options, profile, suite, deadline, caData, clientIdentity) {
  const remaining = remainingMilliseconds(deadline);
  if (remaining <= 0) {
    throw new Error("Probe timed out before this cipher-suite attempt.");
  }
  const socket = await openTlsSocket(
    options,
    STANDARD_PROFILES[profile].version,
    suite,
    remaining,
    caData,
    clientIdentity,
  );
  const details = socketDetails(socket, profile, suite);
  socket.destroy();
  return details;
}

async function probe(options) {
  const normalized = validateOptions(options);
  const deadline = Date.now() + normalized.timeoutMs;
  let caData;
  let caError;
  try {
    caData = await fs.readFile(normalized.caCert);
  } catch (error) {
    caData = null;
    caError = new Error(`Could not read CA certificate file: ${error.message}`);
  }

  let clientIdentity = null;
  let clientError = null;
  if (normalized.clientCert !== undefined) {
    try {
      clientIdentity = {
        cert: await fs.readFile(normalized.clientCert),
        key: await fs.readFile(normalized.clientKey),
        passphrase: normalized.clientKeyPass,
      };
    } catch (error) {
      clientError = new Error(
        `Could not read client certificate or private key: ${error.message}`,
      );
    }
  }

  const attempts = [];
  const protocols = [];
  const cipherSuites = [];

  for (const profile of PROFILE_ORDER) {
    for (const suite of getSuites(profile)) {
      const attempt = {
        backend: "standard",
        profile,
        protocol: STANDARD_PROFILES[profile].protocol,
        cipherSuite: suite.name,
        supported: false,
      };

      if (caError) {
        attempt.error = caError.message;
        attempts.push(attempt);
        continue;
      }
      if (clientError) {
        attempt.error = clientError.message;
        attempts.push(attempt);
        continue;
      }
      if (Date.now() >= deadline) {
        attempt.error = "Probe timed out before this cipher-suite attempt.";
        attempts.push(attempt);
        continue;
      }

      try {
        const details = await probeSuite(
          normalized,
          profile,
          suite,
          deadline,
          caData,
          clientIdentity,
        );
        attempt.supported = true;
        attempt.negotiatedProtocol = details.protocol;
        attempt.negotiatedCipherSuite = details.cipherSuite;
        if (!protocols.includes(attempt.protocol)) {
          protocols.push(attempt.protocol);
        }
        if (!cipherSuites.includes(details.cipherSuite)) {
          cipherSuites.push(details.cipherSuite);
        }
      } catch (error) {
        attempt.error = error && error.message ? error.message : String(error);
      }
      attempts.push(attempt);
    }
  }

  return {
    host: normalized.host,
    port: normalized.port,
    serverName: normalized.serverName,
    protocols,
    cipherSuites,
    attempts,
  };
}

async function exchange(socket, requestData, deadline) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let total = 0;
    const chunks = [];

    function cleanup() {
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("end", onEnd);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
    }

    function fail(error) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      socket.destroy();
      reject(error);
    }

    function succeed() {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks));
    }

    function onData(chunk) {
      total += chunk.length;
      if (total > MAX_RESPONSE_BYTES) {
        fail(new Error("TLS response exceeds the 16 MiB size limit."));
        return;
      }
      chunks.push(chunk);
    }

    function onEnd() {
      succeed();
    }

    function onError(error) {
      fail(error);
    }

    function onClose() {
      if (!settled) {
        fail(new Error("TLS peer closed the connection without close_notify."));
      }
    }

    const remaining = remainingMilliseconds(deadline);
    if (remaining <= 0) {
      fail(new Error("TLS operation timed out."));
      return;
    }
    const timer = setTimeout(() => {
      fail(new Error("TLS operation timed out."));
    }, Math.max(1, remaining));

    socket.on("data", onData);
    socket.once("end", onEnd);
    socket.once("error", onError);
    socket.once("close", onClose);
    socket.write(requestData, (error) => {
      if (error) {
        fail(error);
      }
    });
  });
}

async function request(options) {
  const normalized = validateOptions(options);
  const profile = options.profile;
  if (profile !== "tls12" && profile !== "tls13") {
    throw new Error("Standard TLS requests support only the tls12 and tls13 profiles.");
  }
  if (options.data === undefined || options.data === null) {
    throw new TypeError("options.data must be a non-empty string or Buffer.");
  }
  const requestData = Buffer.isBuffer(options.data)
    ? options.data
    : options.data instanceof Uint8Array
      ? Buffer.from(options.data)
      : typeof options.data === "string"
        ? Buffer.from(options.data)
        : null;
  if (!requestData || requestData.length === 0 || requestData.length > MAX_REQUEST_BYTES) {
    throw new TypeError("options.data must be a non-empty string or Buffer no larger than 16 MiB.");
  }

  const deadline = Date.now() + normalized.timeoutMs;
  const suites = getSuites(profile);
  if (suites.length === 0) {
    throw new Error("No standard TLS cipher suites are available in the local OpenSSL runtime.");
  }

  let caData;
  try {
    caData = await fs.readFile(normalized.caCert);
  } catch (error) {
    throw new Error(`Could not read CA certificate file: ${error.message}`);
  }

  let clientIdentity = null;
  if (normalized.clientCert !== undefined) {
    try {
      clientIdentity = {
        cert: await fs.readFile(normalized.clientCert),
        key: await fs.readFile(normalized.clientKey),
        passphrase: normalized.clientKeyPass,
      };
    } catch (error) {
      throw new Error(
        `Could not read client certificate or private key: ${error.message}`,
      );
    }
  }

  const attemptedCipherSuites = [];
  const attemptErrors = [];
  for (const suite of suites) {
    if (Date.now() >= deadline) {
      attemptErrors.push(`${suite.name}: TLS operation timed out.`);
      break;
    }
    attemptedCipherSuites.push(suite.name);
    try {
      const socket = await openTlsSocket(
        normalized,
        STANDARD_PROFILES[profile].version,
        suite,
        remainingMilliseconds(deadline),
        caData,
        clientIdentity,
      );
      const details = socketDetails(socket, profile, suite);
      const data = await exchange(socket, requestData, deadline);
      return {
        data,
        protocol: details.protocol,
        cipherSuite: details.cipherSuite,
        attemptedCipherSuites,
      };
    } catch (error) {
      attemptErrors.push(
        `${suite.name}: ${error && error.message ? error.message : String(error)}`,
      );
    }
  }

  throw new Error(
    `All standard TLS cipher-suite attempts failed. ${attemptErrors.join(" | ")}`,
  );
}

module.exports = {
  STANDARD_PROFILES,
  STANDARD_SUITES,
  getSuites,
  probe,
  request,
};
