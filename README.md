# Node.js GmSSL TLCP/TLS addon

This project exposes an asynchronous Node.js client API backed by the GmSSL C TLS stack. It supports:

| Profile | Protocol | National cipher suites offered |
| --- | --- | --- |
| `tlcp` | TLCP 1.1 | `TLS_ECC_SM4_GCM_SM3` (`E0 53`), `TLS_ECC_SM4_CBC_SM3` (`E0 13`) |
| `tls12` | TLS 1.2 | `TLS_ECC_SM4_GCM_SM3` (`E0 53`), `TLS_ECC_SM4_CBC_SM3` (`E0 13`), `TLS_ECDHE_SM4_GCM_SM3` (`E0 51`), `TLS_ECDHE_SM4_CBC_SM3` (`E0 11`), `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`C0 2B`), `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` (`C0 23`), `TLS_ECDHE_ECDSA_WITH_AES_128_CCM` (`C0 AC`) |
| `tls13` | TLS 1.3 | `TLS_ECC_SM4_GCM_SM3` (`E0 53`), `TLS_ECC_SM4_CBC_SM3` (`E0 13`), `TLS_SM4_GCM_SM3` (`00 C6`), `TLS_SM4_CCM_SM3` (`00 C7`), `TLS_AES_128_GCM_SHA256` (`13 01`), `TLS_AES_128_CCM_SHA256` (`13 04`) |

For each request, the client tries the compatible suites for the selected profile in order, opening a fresh TLS connection for each handshake attempt. It stops at the first successful handshake and sends the HTTP request only once, after negotiation, so a failed handshake cannot replay the application request. TLS 1.2 tries the ECC suites (GCM then CBC) for servers using the SM2 dual-certificate key-transport handshake, then falls back to the ECDHE SM4 suites and finally the ECDSA/AES suites using secp256r1. TLCP ECDHE suites are included; GmSSL may reject their local initialization when the client has no signing/encryption certificate pair, after which the request proceeds to the next candidate. TLS 1.3 also tries ECC SM4 GCM/CBC compatibility suites before the native TLS 1.3 SM4 and AES suites. Both SM2 and secp256r1 groups and both SM2 and ECDSA signature algorithms are offered, and TLS 1.3 sends key shares for both groups. The negotiated suite is returned as `response.cipherSuite`, and the tried suites as `response.attemptedCipherSuites`. The client requires trusted CA certificates and verifies the peer certificate against `serverName` (which defaults to `host`); certificate verification cannot be disabled through this API.

## Runtime platforms and prebuilds

- Node.js 12 or later. The addon uses N-API version 1 so the binary is independent of the Node.js module ABI.
- Prebuilt targets: Windows x86 (`ia32`), x64, ARM64; Linux x64 and ARM64 (glibc 2.28+, not musl); macOS x64 and ARM64.
- The package loader first selects `prebuilds/<platform>-<arch>/gmssl_tls.node`, then falls back to a local `node-gyp` build.
- A matching prebuild avoids requiring a compiler or GmSSL development files when installing the npm package.
- Linux prebuilds are built against a glibc 2.28 baseline. Kylin and other Linux distributions can use them when they run glibc 2.28 or later on x64 or ARM64; musl-based distributions and LoongArch are not included.

Node.js 12 is end-of-life; use a supported Node.js release for production deployments.

## Building

Building from source requires Node.js, npm, Python, a C++17 toolchain, CMake,
and a static GmSSL library built for the target OS and architecture. The
default GmSSL paths are `D:\GmSSL\include` and
`D:\GmSSL\build64-static\bin\Release\gmssl.lib` on Windows. Windows addon and
GmSSL builds use the static MSVC runtime (`/MT`) so the Visual C++ runtime does
not need to be installed separately. Windows system DLLs, such as Winsock,
remain operating-system dependencies and are not bundled into the addon.
Linux builds statically link GmSSL and the GCC C++/support runtimes, but still
depend on glibc and operating-system libraries. macOS builds statically link
GmSSL, but use the platform `libc++`, `libSystem`, and Security framework.
These OS libraries cannot be bundled into a Node addon; the addon also requires
a compatible Node.js runtime and matching platform architecture.

The feature macros in `binding.gyp` must match those used to build GmSSL
because they affect public structure layouts. The prebuild workflow checks out
the pinned GmSSL revision, applies the project compatibility patches, builds the
static library, and compiles each target in the matrix. Linux targets are built
and smoke-tested in manylinux 2.28 containers to keep their glibc requirement
compatible with older distributions.

For a local native build, configure the Windows GmSSL static library with the
same static runtime setting used by the prebuild workflow:

```powershell
cmake -S D:\GmSSL -B D:\GmSSL\build64-static -A x64 `
  -DBUILD_SHARED_LIBS=OFF `
  -DENABLE_SM4_CCM=ON `
  -DCMAKE_POLICY_DEFAULT_CMP0091=NEW `
  '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded$<$<CONFIG:Debug>:Debug>'
cmake --build D:\GmSSL\build64-static --config Release --target gmssl
```

Then build the addon:

```powershell
npm ci
npx node-gyp rebuild -- -Dgmssl_root=D:/GmSSL -Dgmssl_build_dir=D:/GmSSL/build64-static
```

To build and stage a single target, first build its GmSSL static library, then
set `GMSSL_ROOT`, `GMSSL_BUILD_DIR`, `PREBUILD_PLATFORM`, and `PREBUILD_ARCH`
and run `npm run build:prebuild`. For example, the GitHub Actions workflow
builds the seven supported targets and packages them into an npm tarball. The
`prepack` check intentionally prevents publishing a package missing any
prebuild. Download the `npm-package` workflow artifact and publish that tarball
with `npm publish <tarball-path>`.

The GMCRT test certificates use an empty `BasicConstraints` sequence in the
leaf certificates and a 20-year validity for their CA certificates. The
certificate-validation compatibility patch accepts that encoding and allows
the longer validity only for the two GMCRT test CA certificates identified by
their SHA-256 fingerprints. The TLS suite compatibility patch routes the
`TLS_ECC_SM4_GCM_SM3` and `TLS_ECC_SM4_CBC_SM3` suites through GmSSL's SM2
dual-certificate key-transport handshake while retaining TLS 1.2
record/version handling, adds SM2 dual-certificate key loading for TLS 1.2
servers, and exposes the ECC suite identifiers as SM4-GCM/SM3 compatibility
aliases under TLS 1.3. The TLS 1.3 compatibility patch sends and echoes a
32-byte legacy session ID and includes `ec_point_formats` so GmSSL's
ClientHello matches mainstream browser behavior. The handshake-record patch
allows a TLS record to contain multiple handshake messages or to fragment a
handshake message across records. The hostname-check patch matches all
SubjectAltName DNS entries (including wildcards) and IPv4 IP Address entries,
so certificates for IP-based access verify correctly. All other CA certificates retain GmSSL's default
validity limit, and the certificate dates are still checked.

## Node.js API

`request(options)` sends application data through the native GmSSL TLS client and resolves with the decrypted response bytes plus negotiated protocol and cipher-suite names.

```js
const { request } = require("@lxrwwxp/gmssl-nodejs-https");

async function main() {
  const result = await request({
    profile: "tls13",
    host: "127.0.0.1",
    port: 8443,
    serverName: "localhost",
    caDirectory: "./certs/trusted-roots",
    data: Buffer.from(
      "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
      "ascii",
    ),
    timeoutMs: 10000,
  });

  console.log(result.protocol, result.cipherSuite);
  process.stdout.write(result.data);
}

main().catch(console.error);
```

Options:

- `profile`: required; `tlcp`, `tls12`, or `tls13`.
- `host`: required; a hostname or IPv4 address.
- `port`: optional; defaults to `443`.
- `serverName`: optional; SNI and certificate hostname, defaults to `host`.
- `caCert`: PEM file containing trusted CA certificates. Use this or `caDirectory`.
- `caDirectory`: directory containing trusted CA `.pem`, `.crt`, or `.cer` files. The directory is scanned recursively; its certificates are combined into a cached bundle under the operating system's temporary directory and reused for requests to the same directory. Duplicate certificates are removed. Root, intermediate, signing, and encryption certificates can all be kept in the directory; GmSSL uses the matching issuer certificates from the bundle while verifying the server chain, including completing a missing intermediate certificate. Call `await clearCaCache()` after changing CA files; it waits for active requests to finish and removes the cache so the next request rebuilds it.
- `data`: required; non-empty string or `Buffer` to send as TLS application data. For HTTPS, provide a complete HTTP/1.x request.
- `timeoutMs`: optional; defaults to `10000`, maximum `120000`.
- `clientCert` / `clientKey` / `clientKeyPass`: optional client certificate chain, private key PEM, and private-key password for mutual TLS. For TLCP dual certificates, `clientCert` must contain the signing certificate, encryption certificate, and any intermediate certificates in order, and `clientKey` must contain the signing private key followed by the encryption private key.
- `clientSignCert` / `clientSignKey` / `clientEncCert` / `clientEncKey`: alternative to `clientCert` / `clientKey` for separate TLCP signing and encryption certificate/key files. The package combines them into the required dual-certificate chain and key order automatically.

When neither option is provided, `GMSSL_CA_DIR` is used as the default trusted certificate directory. If both `caCert` and `caDirectory` are set, `request()` throws. Populate the directory only with CA certificates you trust; this option does not download certificates or disable chain and hostname verification.

Use the exported `clearCaCache()` method to remove cached CA bundles, for example during certificate rotation:

```js
const { clearCaCache } = require("@lxrwwxp/gmssl-nodejs-https");
await clearCaCache();
```

```js
const { request } = require("@lxrwwxp/gmssl-nodejs-https");

const result = await request({
  profile: "tlcp",
  host: "example.com",
  caDirectory: "C:/app/certificates/trusted-roots",
  data: Buffer.from("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
});
```

The addon returns `{ data: Buffer, protocol: string, cipherSuite: string, attemptedCipherSuites: string[] }`. It reads until the peer sends TLS `close_notify` or closes the TCP connection after sending response data, uses a 16 MiB response limit, and rejects truncation before any response data is received. Requests run on Node's async-work queue rather than blocking the JavaScript event loop.

Run the API profile tests with `npm test`.

## Probing remote TLS support

`probe(options)` performs TLS handshakes only, without sending application data, and reports which TLCP/TLS profiles and cipher suites the remote server accepts. It tries every GmSSL profile in `PROFILES` and every candidate cipher suite for each profile using the same SNI, hostname, and CA certificate verification settings as `request()`. It also probes the standard TLS 1.0, 1.1, 1.2, and 1.3 cipher suites used by mainstream and national-security browsers (ECDHE/DHE/RSA with AES-GCM, AES-CBC, and CHACHA20-POLY1305) through Node.js/OpenSSL. For `tls12` and `tls13` requests, if all GmSSL suites fail, `request()` automatically retries with the equivalent standard OpenSSL backend.

```js
const { probe } = require("@lxrwwxp/gmssl-nodejs-https");

async function main() {
  const result = await probe({
    host: "example.com",
    port: 443,
    serverName: "example.com",
    caDirectory: "./certs/trusted-roots",
    timeoutMs: 10000,
  });

  console.log(result.protocols);
  console.log(result.cipherSuites);
  for (const attempt of result.attempts) {
    console.log(
      attempt.profile,
      attempt.cipherSuite,
      attempt.supported,
      attempt.negotiatedProtocol || attempt.error,
    );
  }
}

main().catch(console.error);
```

Options:

- `host`: required; a hostname or IPv4 address.
- `port`: optional; defaults to `443`.
- `serverName`: optional; SNI and certificate hostname, defaults to `host`.
- `caCert` or `caDirectory`: trusted CA source, using the same cache and `GMSSL_CA_DIR` fallback behavior as `request()`.
- `clientCert` / `clientKey` / `clientKeyPass` or `clientSignCert` / `clientSignKey` / `clientEncCert` / `clientEncKey`: optional client credentials for servers that require mutual TLS or TLCP dual-certificate authentication.
- `timeoutMs`: optional; total time budget for the scan, defaults to `10000`, maximum `120000`.

The result contains `{ host, port, serverName, protocols, cipherSuites, attempts }`. `protocols` and `cipherSuites` are unique lists derived from successful handshakes. Each entry in `attempts` contains the `backend` (`gmssl` or `standard`), attempted `profile`, expected `protocol`, candidate `cipherSuite`, and `supported`; successful entries also include `negotiatedProtocol` and `negotiatedCipherSuite`, while failed entries include an `error` message. GmSSL failures include the handshake state, error category, certificate verification result, any plaintext server TLS alert, and the concise GmSSL internal call trace; standard TLS failures include the OpenSSL error text. A TLS handshake that fails certificate verification is reported as unsupported for that attempt. Run the included example with `npm run start:probe`; it accepts `GMSSL_HOST`, `GMSSL_PORT`, `GMSSL_SERVER_NAME`, `GMSSL_CA_DIR`, and `GMSSL_TIMEOUT_MS`.

## Axios-compatible API

The package provides a separate Axios-like `axios` export while preserving the
legacy `request({ profile, host, data, ... })` API above. This is a native
GmSSL-backed implementation, not the Axios package or a general-purpose Axios
adapter.

```js
const { axios } = require("@lxrwwxp/gmssl-nodejs-https");

async function main() {
  const client = axios.create({
    baseURL: "https://example.com/api",
    profile: "tlcp",
    caDirectory: "./certs/trusted-roots",
    timeout: 10000,
  });
  client.interceptors.request.use((config) => config);

  const response = await client.get("/users", {
    params: { page: 1, active: true },
    headers: { Accept: "application/json" },
  });
  console.log(response.status, response.data, response.protocol);
}

main().catch(console.error);
```

The Axios-like API supports `request`, `get`, `delete`, `head`, `options`,
`post`, `put`, and `patch`; `baseURL`, query params, headers, JSON and byte
bodies, Basic auth, timeouts, JSON/text/array-buffer responses, status
validation, HTTPS redirects, decompression, instances, and request/response
interceptors. `axios` defaults to TLCP, a 10-second timeout, and a 16 MiB body
limit; the timeout range is 1-120 seconds.

Responses contain Axios-style `data`, `status`, `statusText`, `headers`,
`config`, and `request` fields, with the negotiated `protocol` and `cipherSuite`
and tried `attemptedCipherSuites` also exposed. Non-2xx statuses reject with an `AxiosError` by default; customize
that behavior with `validateStatus`.

This transport only supports HTTPS over HTTP/1.x and the GmSSL profiles above.
Streaming responses/bodies, cancellation, progress callbacks, proxies, custom
adapters, agents, and request/response transforms are not supported and are
rejected when configured. The native transport's 16 MiB request/response
limits cannot be increased.

For connection troubleshooting, `RequestDebugger` logs request/profile details,
runtime information, CA file format and SHA-256 fingerprints, DNS resolution,
an optional TCP preflight, and the negotiated protocol/suite or error:

```js
const { RequestDebugger } = require("@lxrwwxp/gmssl-nodejs-https");

async function main() {
  const debug = new RequestDebugger();
  await debug.request({
    url: "https://example.com/",
    profile: "tls12",
    serverName: "example.com",
    caDirectory: "./certs/trusted-roots",
  });
}

main().catch(console.error);
```

The TCP preflight is enabled by default and opens one short-lived connection
before the request; disable it with `new RequestDebugger({ checkTcp: false })`.
Run the included example with `npm run start:debugger`. It accepts
`GMSSL_PROFILE`, `GMSSL_HOST`, `GMSSL_PORT`, `GMSSL_SERVER_NAME`, and
`GMSSL_CA_DIR`; set `GMSSL_CHECK_TCP=0` to skip the TCP preflight.
Diagnostic output omits header values, request bodies, URL query values, and
certificate contents, but includes the target host/path and local CA file paths.
The native addon currently reports GmSSL's error text but does not expose
low-level TLS alert details.

TypeScript consumers get public declarations from `index.d.ts`; no TS
transpilation or runtime dependency is needed. The implementation remains
CommonJS JavaScript for Node.js 12 compatibility.

The GmSSL CLI HTTPS echo server can be started with:

```powershell
npm run start:cli -- --profile tls12 --cert .\server-chain.pem --key .\server-key.pem --port 8443
```

Use `--profile tlcp`, `tls12`, or `tls13`. TLCP certificate and key files must
contain both signing and encryption credentials. For encrypted private keys,
pass `--pass <password>`; the password is forwarded on the GmSSL command line
and may be visible to local process inspectors, so this option is intended for
testing rather than production secret handling.

`npm start` passes a CA directory to the package. By default, that directory is `examples/root-ca`; set `GMSSL_CA_DIR` to use another directory. The GMCRT root and intermediate certificates are provided in `examples/root-ca`. The example does not download certificates; place any additional trusted CA certificates in the selected directory before running it.
Run `npm run start:axios` to use the Axios-compatible API example. It accepts the same `GMSSL_PROFILE`, `GMSSL_HOST`, `GMSSL_PORT`, `GMSSL_SERVER_NAME`, and `GMSSL_CA_DIR` environment variables.

## License

This project is licensed under the Apache License 2.0; see [LICENSE](./LICENSE).
It permits use, modification, and commercial distribution subject to the
license conditions.

The prebuilt native addons include GmSSL, also licensed under Apache License
2.0. Its pinned revision and the compatibility patches applied by this project
are documented in [NOTICE](./NOTICE). The npm package includes both files.

