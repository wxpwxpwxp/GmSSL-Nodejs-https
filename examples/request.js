"use strict";

const path = require("path");
const { request } = require("..");

async function main() {
  const profile = process.env.GMSSL_PROFILE || "tlcp";
  const host = process.env.GMSSL_HOST || "test1.gmssl.cn";
  const port = Number(process.env.GMSSL_PORT || "443");
  const serverName = process.env.GMSSL_SERVER_NAME || host;
  const caDirectory =
    process.env.GMSSL_CA_DIR || path.join(__dirname, "root-ca");

  const data = Buffer.from(
    `GET / HTTP/1.1\r\nHost: ${serverName}\r\nConnection: close\r\n\r\n`,
    "ascii",
  );
  const result = await request({ profile, host, port, serverName, caDirectory, data });

  console.log(`Negotiated ${result.protocol} with ${result.cipherSuite}`);
  process.stdout.write(result.data);
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
