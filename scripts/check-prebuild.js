"use strict";

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const prebuildPath = path.join(
  root,
  "prebuilds",
  `${process.platform}-${process.arch}`,
  "gmssl_tls.node",
);
const localBuildPath = path.join(root, "build", "Release", "gmssl_tls.node");

if (!fs.existsSync(prebuildPath) && !fs.existsSync(localBuildPath)) {
  console.warn(
    `No GmSSL native binary for ${process.platform}-${process.arch}. ` +
      "Run npm run build:native after configuring GmSSL, or install a package with prebuilds.",
  );
}
