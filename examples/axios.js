"use strict";

const path = require("path");
const { axios } = require("..");

async function main() {
  const profile = process.env.GMSSL_PROFILE || "tls12";
  const host = process.env.GMSSL_HOST || "test1.gmssl.cn";
  const port = Number(process.env.GMSSL_PORT || "443");
  const serverName = process.env.GMSSL_SERVER_NAME || host;
  const caDirectory =
    process.env.GMSSL_CA_DIR || path.join(__dirname, "root-ca");

  const response = await axios.get(`https://${host}:${port}/`, {
    profile,
    serverName,
    caDirectory,
    responseType: "text",
  });

  console.log(`HTTP ${response.status}`);
  console.log(`Negotiated ${response.protocol} with ${response.cipherSuite}`);
  process.stdout.write(response.data);
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
