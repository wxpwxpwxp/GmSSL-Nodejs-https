"use strict";

const crypto = require("crypto");
const fs = require("fs").promises;
const os = require("os");
const path = require("path");

const CERTIFICATE_EXTENSIONS = new Set([".cer", ".crt", ".pem"]);
const CERTIFICATE_PATTERN =
  /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const CA_CACHE_DIRECTORY = path.join(os.tmpdir(), "gmssl-nodejs-https", "ca");
const bundleCache = new Map();
let clearPromise;

async function removeCachedBundle(bundlePath) {
  try {
    await fs.unlink(bundlePath);
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }
}

async function writeCachedBundle(bundlePath, contents) {
  const temporaryPath = `${bundlePath}.${process.pid}.${crypto
    .randomBytes(8)
    .toString("hex")}.tmp`;
  await fs.writeFile(temporaryPath, contents, { flag: "wx", mode: 0o600 });
  try {
    await fs.rename(temporaryPath, bundlePath);
  } catch (error) {
    if (error.code !== "EEXIST" && error.code !== "EPERM") {
      await removeCachedBundle(temporaryPath);
      throw error;
    }
    try {
      await fs.access(bundlePath);
    } catch (_) {
      await removeCachedBundle(temporaryPath);
      throw error;
    }
    await removeCachedBundle(temporaryPath);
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

function dedupeCertificates(certificates) {
  const seen = new Set();
  const unique = [];
  for (const certificate of certificates) {
    const key = certificate.replace(/\r\n/g, "\n").trim();
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(certificate);
    }
  }
  return unique;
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

  const selected = dedupeCertificates(certificates);
  const contents = `${selected.join("\n")}\n`;
  const cacheKey = crypto
    .createHash("sha256")
    .update(path.resolve(directory))
    .update("\0")
    .update(contents)
    .digest("hex");
  await fs.mkdir(CA_CACHE_DIRECTORY, { recursive: true, mode: 0o700 });
  const caCert = path.join(CA_CACHE_DIRECTORY, `${cacheKey}.pem`);
  await writeCachedBundle(caCert, contents);

  return {
    caCert,
    cleanup: () => removeCachedBundle(caCert),
  };
}

function createCacheEntry(directory) {
  const entry = { active: 0, idleWaiters: [] };
  entry.promise = createCaBundle(directory)
    .then((bundle) => {
      entry.bundle = bundle;
      return bundle;
    })
    .catch((error) => {
      if (bundleCache.get(path.resolve(directory)) === entry) {
        bundleCache.delete(path.resolve(directory));
      }
      throw error;
    });
  return entry;
}

function releaseEntry(entry) {
  entry.active -= 1;
  if (entry.active === 0) {
    for (const resolve of entry.idleWaiters.splice(0)) {
      resolve();
    }
  }
}

async function acquireCaBundle(directory) {
  if (clearPromise) {
    await clearPromise;
  }
  if (typeof directory !== "string" || directory.length === 0) {
    throw new TypeError("options.caDirectory must be a non-empty directory path.");
  }

  const resolvedDirectory = path.resolve(directory);
  let entry = bundleCache.get(resolvedDirectory);
  if (!entry) {
    entry = createCacheEntry(resolvedDirectory);
    bundleCache.set(resolvedDirectory, entry);
  }
  entry.active += 1;
  try {
    const bundle = await entry.promise;
    return {
      bundle,
      release: () => releaseEntry(entry),
    };
  } catch (error) {
    releaseEntry(entry);
    throw error;
  }
}

async function waitForEntryIdle(entry) {
  if (entry.active > 0) {
    await new Promise((resolve) => entry.idleWaiters.push(resolve));
  }
}

async function clearCaCacheContents() {
  const entries = Array.from(bundleCache.values());
  await Promise.all(entries.map((entry) => entry.promise.catch(() => undefined)));
  await Promise.all(entries.map(waitForEntryIdle));

  const files = await fs.readdir(CA_CACHE_DIRECTORY).catch((error) => {
    if (error.code === "ENOENT") {
      return [];
    }
    throw error;
  });
  for (const file of files) {
    await removeCachedBundle(path.join(CA_CACHE_DIRECTORY, file));
  }
  try {
    await fs.rmdir(CA_CACHE_DIRECTORY);
    await fs.rmdir(path.dirname(CA_CACHE_DIRECTORY));
  } catch (error) {
    if (error.code !== "ENOENT" && error.code !== "ENOTEMPTY") {
      throw error;
    }
  }
  bundleCache.clear();
}

function clearCaCache() {
  if (!clearPromise) {
    clearPromise = clearCaCacheContents().finally(() => {
      clearPromise = undefined;
    });
  }
  return clearPromise;
}

module.exports = { acquireCaBundle, clearCaCache, createCaBundle };
