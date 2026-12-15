"use strict";

const fs = require("fs").promises;
const os = require("os");
const path = require("path");

const CERTIFICATE_EXTENSIONS = new Set([".cer", ".crt", ".pem"]);
const CERTIFICATE_PATTERN =
  /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

async function removeTemporaryBundle(directory, bundlePath) {
  try {
    await fs.unlink(bundlePath);
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }
  try {
    await fs.rmdir(directory);
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }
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

async function createCaBundle(directory) {
  if (typeof directory !== "string" || directory.length === 0) {
    throw new TypeError("options.caDirectory must be a non-empty directory path.");
  }

  const files = await findCertificateFiles(path.resolve(directory));
  if (files.length === 0) {
    throw new Error(`No .pem, .crt, or .cer trusted CA certificates found in ${directory}.`);
  }

  const certificates = [];
  for (const file of files) {
    const pem = await fs.readFile(file, "utf8");
    const matches = pem.match(CERTIFICATE_PATTERN);
    if (!matches || matches.length === 0) {
      throw new Error(`No PEM certificates found in ${file}.`);
    }
    certificates.push(...matches);
  }

  const temporaryDirectory = await fs.mkdtemp(path.join(os.tmpdir(), "gmssl-ca-"));
  const caCert = path.join(temporaryDirectory, "roots.pem");
  try {
    await fs.writeFile(caCert, `${certificates.join("\n")}\n`, "ascii");
  } catch (error) {
    await removeTemporaryBundle(temporaryDirectory, caCert);
    throw error;
  }

  return {
    caCert,
    cleanup: () => removeTemporaryBundle(temporaryDirectory, caCert),
  };
}

module.exports = { createCaBundle };
