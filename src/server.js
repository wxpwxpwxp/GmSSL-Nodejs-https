"use strict";

const { spawn } = require("child_process");
const { accessSync, constants } = require("fs");
const { PROFILES, buildServerArgs } = require("./profiles");

function usage() {
  return [
    "Usage: npm run start:cli -- --profile <tlcp|tls12|tls13> --cert <file> --key <file> [options]",
    "",
    "Options:",
    "  --profile   Protocol profile to run (required)",
    "  --cert      Server certificate PEM (required)",
    "  --key       Server private key PEM (required)",
    "  --pass      Private key password (visible in the process command line)",
    "  --port      Listening port (default: 8443)",
    "  --gmssl     GmSSL executable or path (default: gmssl)",
    "  --help      Show this help",
    "",
    "TLCP certificate/key PEM files must contain both signing and encryption credentials.",
  ].join("\n");
}

function parseOptions(argv) {
  const values = { port: "8443", gmssl: "gmssl", help: false };
  const positionals = [];
  const stringOptions = new Set(["profile", "cert", "key", "pass", "port", "gmssl"]);

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--help") {
      values.help = true;
      continue;
    }
    if (!argument.startsWith("--")) {
      positionals.push(argument);
      continue;
    }

    const separator = argument.indexOf("=");
    const name = argument.slice(2, separator === -1 ? undefined : separator);
    if (!stringOptions.has(name)) {
      throw new Error(`Unknown option "--${name}".`);
    }
    const value =
      separator === -1 ? argv[++index] : argument.slice(separator + 1);
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`Option "--${name}" requires a value.`);
    }
    values[name] = value;
  }

  if (values.help) {
    return { help: true };
  }
  if (positionals.length) {
    throw new Error(`Unexpected positional arguments: ${positionals.join(" ")}`);
  }
  if (!values.profile || !values.cert || !values.key) {
    throw new Error("--profile, --cert, and --key are required.");
  }
  if (!PROFILES[values.profile]) {
    throw new Error(`Unknown profile "${values.profile}". Choose tlcp, tls12, or tls13.`);
  }
  if (!/^\d+$/.test(values.port)) {
    throw new Error("--port must be an integer between 1 and 65535.");
  }

  const port = Number(values.port);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error("--port must be an integer between 1 and 65535.");
  }

  return { ...values, port };
}

function main(argv) {
  let options;
  try {
    options = parseOptions(argv);
  } catch (error) {
    console.error(error.message);
    console.error(usage());
    process.exitCode = 2;
    return;
  }

  if (options.help) {
    console.log(usage());
    return;
  }

  try {
    accessSync(options.cert, constants.R_OK);
    accessSync(options.key, constants.R_OK);
  } catch (error) {
    console.error(`Cannot read certificate or key file: ${error.message}`);
    process.exitCode = 2;
    return;
  }

  const args = buildServerArgs(options.profile, options);
  console.log(
    `Starting ${options.profile} HTTPS echo server on port ${options.port} ` +
      `with ${PROFILES[options.profile].cipherSuite}`,
  );
  const child = spawn(options.gmssl, args, { stdio: "inherit" });

  child.once("error", (error) => {
    console.error(`Failed to start GmSSL CLI "${options.gmssl}": ${error.message}`);
    process.exitCode = 1;
  });
  child.once("exit", (code, signal) => {
    if (signal) {
      console.error(`GmSSL CLI exited after signal ${signal}.`);
      process.exitCode = 1;
    } else {
      process.exitCode = code === null ? 1 : code;
    }
  });

  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, () => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill(signal);
      }
    });
  }
}

if (require.main === module) {
  main(process.argv.slice(2));
}

module.exports = { main, parseOptions, usage };
