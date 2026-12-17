"use strict";

const path = require("path");
const { RequestDebugger } = require("..");

async function main() {
  const profile = process.env.GMSSL_PROFILE || "tls12";
  const host = process.env.GMSSL_HOST || "test1.gmssl.cn";
  const port = Number(process.env.GMSSL_PORT || "443");
  const serverName = process.env.GMSSL_SERVER_NAME || host;
  const caDirectory =
    process.env.GMSSL_CA_DIR || path.join(__dirname, "root-ca");
  const checkTcp = process.env.GMSSL_CHECK_TCP !== "0";
  const url = `https://${host}:${port}/`;
  const debuggerClient = new RequestDebugger({ checkTcp });

  await debuggerClient.request({
    url,
    profile,
    serverName,
    caDirectory,
    responseType: "text",
  });
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
