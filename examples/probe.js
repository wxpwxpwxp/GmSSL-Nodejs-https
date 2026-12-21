"use strict";

const path = require("path");
const { probe } = require("..");

async function main() {
  const host = process.env.GMSSL_HOST || "test1.gmssl.cn";
  const port = Number(process.env.GMSSL_PORT || "443");
  const serverName = process.env.GMSSL_SERVER_NAME || host;
  const caDirectory =
    process.env.GMSSL_CA_DIR || path.join(__dirname, "root-ca");
  const timeoutMs = Number(process.env.GMSSL_TIMEOUT_MS || "10000");

  const result = await probe({
    host,
    port,
    serverName,
    caDirectory,
    timeoutMs,
  });

  console.log(`Target: ${result.host}:${result.port} (SNI: ${result.serverName})`);
  console.log(`Supported protocols: ${result.protocols.join(", ") || "none"}`);
  console.log(`Supported cipher suites: ${result.cipherSuites.join(", ") || "none"}`);
  for (const attempt of result.attempts) {
    const status = attempt.supported
      ? `supported (${attempt.negotiatedProtocol} / ${attempt.negotiatedCipherSuite})`
      : `unsupported (${attempt.error})`;
    console.log(
      `  ${attempt.backend.padEnd(8)} ${attempt.profile.padEnd(5)} ` +
        `${attempt.protocol.padEnd(9)} ${attempt.cipherSuite}: ${status}`,
    );
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
