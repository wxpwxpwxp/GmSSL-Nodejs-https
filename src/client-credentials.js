"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");

const CERTIFICATE_PATTERN =
  /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const CLIENT_CERTIFICATE_OPTIONS = [
  "clientSignCert",
  "clientSignKey",
  "clientEncCert",
  "clientEncKey",
];

function ensureTrailingNewline(contents) {
  return contents.endsWith("\n") ? contents : `${contents}\n`;
}

function readCertificates(file, optionName) {
  if (typeof file !== "string" || file.length === 0) {
    throw new TypeError(`${optionName} must be a non-empty PEM certificate path.`);
  }
  let contents;
  try {
    contents = fs.readFileSync(file, "utf8");
  } catch (error) {
    throw new Error(`Could not read ${optionName} "${file}": ${error.message}`);
  }
  const matches = contents.match(CERTIFICATE_PATTERN);
  if (!matches || matches.length === 0) {
    throw new Error(`No PEM certificates found in ${optionName} "${file}".`);
  }
  return matches;
}

function readPrivateKeys(file, optionName) {
  if (typeof file !== "string" || file.length === 0) {
    throw new TypeError(`${optionName} must be a non-empty PEM private-key path.`);
  }
  try {
    return ensureTrailingNewline(fs.readFileSync(file, "utf8"));
  } catch (error) {
    throw new Error(`Could not read ${optionName} "${file}": ${error.message}`);
  }
}

function dedupe(certificates) {
  const seen = new Set();
  const result = [];
  for (const certificate of certificates) {
    const key = certificate.replace(/\r\n/g, "\n").trim();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(certificate);
    }
  }
  return result;
}

function removeDirectory(directory) {
  try {
    for (const entry of fs.readdirSync(directory)) {
      const entryPath = path.join(directory, entry);
      if (fs.statSync(entryPath).isDirectory()) {
        removeDirectory(entryPath);
      } else {
        fs.unlinkSync(entryPath);
      }
    }
    fs.rmdirSync(directory);
  } catch (_) {
    return;
  }
}

function prepareClientCredentials(options) {
  if (!options || typeof options !== "object") {
    return { options, cleanup: () => undefined };
  }

  const separateProvided = CLIENT_CERTIFICATE_OPTIONS.some(
    (name) => options[name] !== undefined,
  );
  if (!separateProvided) {
    return { options, cleanup: () => undefined };
  }

  if (options.clientCert !== undefined || options.clientKey !== undefined) {
    throw new TypeError(
      "Specify either clientCert/clientKey or clientSignCert/clientSignKey/clientEncCert/clientEncKey, not both.",
    );
  }

  for (const name of CLIENT_CERTIFICATE_OPTIONS) {
    if (typeof options[name] !== "string" || options[name].length === 0) {
      throw new TypeError(
        `${name} must be provided when using separate TLCP dual-certificate files.`,
      );
    }
  }

  const signCertificates = readCertificates(options.clientSignCert, "clientSignCert");
  const encCertificates = readCertificates(options.clientEncCert, "clientEncCert");
  const chain = dedupe([
    signCertificates[0],
    encCertificates[0],
    ...signCertificates.slice(1),
    ...encCertificates.slice(1),
  ]);
  const keys =
    readPrivateKeys(options.clientSignKey, "clientSignKey") +
    readPrivateKeys(options.clientEncKey, "clientEncKey");

  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "gmssl-client-"));
  const clientCert = path.join(directory, "client-chain.pem");
  const clientKey = path.join(directory, "client-keys.pem");
  try {
    fs.writeFileSync(clientCert, `${chain.join("\n")}\n`, { mode: 0o600 });
    fs.writeFileSync(clientKey, keys, { mode: 0o600 });
  } catch (error) {
    removeDirectory(directory);
    throw error;
  }

  return {
    options: { ...options, clientCert, clientKey },
    cleanup: () => removeDirectory(directory),
  };
}

module.exports = { prepareClientCredentials };
