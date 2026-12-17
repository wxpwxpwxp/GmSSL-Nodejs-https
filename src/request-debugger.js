"use strict";

const crypto = require("crypto");
const dns = require("dns");
const fs = require("fs").promises;
const net = require("net");
const os = require("os");
const path = require("path");
const TLS_PROFILES = require("./tls-profiles");

const CERTIFICATE_EXTENSIONS = new Set([".cer", ".crt", ".pem"]);
const PEM_CERTIFICATE_PATTERN =
  /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const MAX_TCP_CHECK_MS = 5000;

function firstDefined(...values) {
  return values.find((value) => value !== undefined);
}

function safeTarget(parsedUrl) {
  return {
    origin: parsedUrl.origin,
    path: parsedUrl.pathname,
    queryParameterCount: Array.from(parsedUrl.searchParams.keys()).length,
  };
}

function bodySummary(data) {
  if (data === undefined || data === null) {
    return { type: "empty", bytes: 0 };
  }
  if (Buffer.isBuffer(data)) {
    return { type: "Buffer", bytes: data.length };
  }
  if (typeof data === "string") {
    return { type: "string", bytes: Buffer.byteLength(data) };
  }
  if (ArrayBuffer.isView(data)) {
    return { type: data.constructor.name, bytes: data.byteLength };
  }
  return { type: typeof data, bytes: "not measured" };
}

async function findCertificateFiles(directory) {
  const entries = await fs.readdir(directory, { withFileTypes: true });
  entries.sort((left, right) => left.name.localeCompare(right.name));

  const files = [];
  for (const entry of entries) {
    const entryPath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await findCertificateFiles(entryPath)));
    } else if (
      entry.isFile() &&
      CERTIFICATE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())
    ) {
      files.push(entryPath);
    }
  }
  return files;
}

async function inspectCertificateFile(file) {
  const details = { path: path.resolve(file) };
  try {
    const contents = await fs.readFile(file);
    const pemMatches = contents.toString("ascii").match(PEM_CERTIFICATE_PATTERN) || [];
    details.bytes = contents.length;
    details.sha256 = crypto.createHash("sha256").update(contents).digest("hex");
    details.format = pemMatches.length ? "PEM" : "DER-or-unrecognized";
    details.pemCertificateCount = pemMatches.length;
    if (pemMatches.length === 0) {
      details.warning = "The CA loader requires PEM certificate blocks; this file may be DER encoded.";
    }
  } catch (error) {
    details.error = error.message;
    if (error.code) {
      details.errorCode = error.code;
    }
  }
  return details;
}

async function inspectCaSources(config, defaults) {
  const caCert = firstDefined(config.caCert, defaults.caCert);
  const configuredDirectory = firstDefined(config.caDirectory, defaults.caDirectory);
  const caDirectory = configuredDirectory !== undefined
    ? configuredDirectory
    : caCert === undefined
      ? process.env.GMSSL_CA_DIR
      : undefined;
  const report = {
    caCert: caCert === undefined ? undefined : path.resolve(caCert),
    caDirectory: caDirectory === undefined ? undefined : path.resolve(caDirectory),
    files: [],
    warnings: [],
  };

  if (caCert !== undefined && caDirectory !== undefined) {
    report.warnings.push("Specify either caCert or caDirectory, not both.");
  }
  if (caCert === undefined && caDirectory === undefined) {
    report.warnings.push("No CA source is configured.");
    return report;
  }

  if (caCert !== undefined) {
    report.files.push(await inspectCertificateFile(caCert));
  }
  if (caDirectory !== undefined) {
    try {
      const files = await findCertificateFiles(path.resolve(caDirectory));
      report.files.push(...(await Promise.all(files.map(inspectCertificateFile))));
      if (files.length === 0) {
        report.warnings.push("No .pem, .crt, or .cer files were found in caDirectory.");
      }
    } catch (error) {
      report.warnings.push(`Could not inspect caDirectory: ${error.message}`);
    }
  }

  if (report.files.some((file) => file.pemCertificateCount === 0)) {
    report.warnings.push(
      "Non-PEM CA files are not currently converted by the CA loader; use PEM-encoded certificates.",
    );
  }
  return report;
}

function checkTcp(address, port, timeoutMs) {
  return new Promise((resolve) => {
    let socket;
    try {
      socket = net.createConnection({ host: address, port, family: 4 });
    } catch (error) {
      resolve({
        reachable: false,
        error: error.message,
        ...(error.code ? { errorCode: error.code } : {}),
      });
      return;
    }
    const timeout = Math.min(timeoutMs, MAX_TCP_CHECK_MS);
    let completed = false;
    const timer = setTimeout(() => {
      socket.destroy();
      finish({ reachable: false, error: `TCP check timed out after ${timeout} ms.` });
    }, timeout);

    function finish(result) {
      if (completed) {
        return;
      }
      completed = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    }

    socket.once("connect", () => {
      finish({
        reachable: true,
        remoteAddress: socket.remoteAddress,
        remotePort: socket.remotePort,
      });
    });
    socket.once("error", (error) => {
      finish({
        reachable: false,
        error: error.message,
        ...(error.code ? { errorCode: error.code } : {}),
      });
    });
  });
}

class RequestDebugger {
  constructor(options) {
    const settings = options || {};
    if (
      settings.client !== undefined &&
      (!settings.client ||
        typeof settings.client.request !== "function" ||
        typeof settings.client.getUri !== "function")
    ) {
      throw new TypeError("RequestDebugger client must be an Axios-compatible instance.");
    }
    if (
      settings.logger !== undefined &&
      typeof settings.logger !== "function"
    ) {
      throw new TypeError("RequestDebugger logger must be a function.");
    }
    if (
      settings.checkTcp !== undefined &&
      typeof settings.checkTcp !== "boolean"
    ) {
      throw new TypeError("RequestDebugger checkTcp must be a boolean.");
    }

    this.client = settings.client || require("./index").axios;
    this.logger = settings.logger || ((line) => console.log(line));
    this.checkTcpEnabled = settings.checkTcp !== false;
  }

  log(event, details) {
    this.logger(`[GmSSL request debug] ${JSON.stringify({ event, ...details }, null, 2)}`);
  }

  async request(config) {
    if (!config || typeof config !== "object" || Array.isArray(config)) {
      throw new TypeError("RequestDebugger.request requires an Axios config object.");
    }

    const defaults = this.client.defaults || {};
    const parsedUrl = new URL(this.client.getUri(config));
    const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");
    const port = Number(
      firstDefined(config.port, defaults.port, parsedUrl.port || 443),
    );
    const profile = config.profile || defaults.profile || "tlcp";
    const profileInfo = Object.prototype.hasOwnProperty.call(TLS_PROFILES, profile)
      ? TLS_PROFILES[profile]
      : undefined;
    const serverName = config.serverName || defaults.serverName || hostname;
    const headers = {
      ...(defaults.headers || {}),
      ...(config.headers || {}),
    };
    const timeoutMs = firstDefined(config.timeout, defaults.timeout, 10000);
    const ca = await inspectCaSources(config, defaults);

    this.log("request", {
      timestamp: new Date().toISOString(),
      runtime: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        osRelease: os.release(),
      },
      request: {
        method: String(firstDefined(config.method, "GET")).toUpperCase(),
        target: safeTarget(parsedUrl),
        host: hostname,
        port,
        serverName,
        profile,
        expectedProtocol: profileInfo ? profileInfo.protocol : "unknown profile",
        candidateCipherSuites: profileInfo
          ? profileInfo.cipherSuites
          : ["unknown profile"],
        timeoutMs,
        headerNames: Object.keys(headers),
        body: bodySummary(config.data),
      },
      ca,
      tcpPreflight: this.checkTcpEnabled ? "enabled" : "disabled",
    });

    let addresses = [];
    try {
      addresses = await dns.promises.lookup(hostname, { all: true, family: 4 });
      this.log("dns", {
        host: hostname,
        ipv4Addresses: addresses.map((address) => address.address),
      });
    } catch (error) {
      this.log("dns", {
        host: hostname,
        error: error.message,
        ...(error.code ? { errorCode: error.code } : {}),
      });
    }

    if (this.checkTcpEnabled) {
      if (addresses.length === 0) {
        this.log("tcp", {
          host: hostname,
          port,
          skipped: "No IPv4 address was resolved.",
        });
      } else {
        const tcpResult = await checkTcp(addresses[0].address, port, timeoutMs);
        this.log("tcp", {
          host: hostname,
          address: addresses[0].address,
          port,
          ...tcpResult,
        });
      }
    }

    const startedAt = Date.now();
    try {
      const response = await this.client.request(config);
      this.log("success", {
        elapsedMs: Date.now() - startedAt,
        status: response.status,
        negotiatedProtocol: response.protocol,
        negotiatedCipherSuite: response.cipherSuite,
        attemptedCipherSuites: response.attemptedCipherSuites,
      });
      return response;
    } catch (error) {
      this.log("failure", {
        elapsedMs: Date.now() - startedAt,
        name: error && error.name,
        code: error && error.code,
        message: error && error.message ? error.message : String(error),
        stack: error && error.stack,
        cause: error && error.cause
          ? {
              name: error.cause.name,
              code: error.cause.code,
              message: error.cause.message,
            }
          : undefined,
        response: error && error.response
          ? {
              status: error.response.status,
              protocol: error.response.protocol,
              cipherSuite: error.response.cipherSuite,
            }
          : undefined,
      });
      throw error;
    }
  }
}

module.exports = { RequestDebugger };
