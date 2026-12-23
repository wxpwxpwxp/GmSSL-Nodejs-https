"use strict";

const { URL } = require("url");
const zlib = require("zlib");

const MAX_NATIVE_BYTES = 16 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_MAX_IDLE_CONNECTIONS = 8;
const MAX_IDLE_CONNECTIONS = 256;
const DEFAULT_KEEP_ALIVE_TIMEOUT_MS = 30000;
const MAX_KEEP_ALIVE_TIMEOUT_MS = 600000;
const HEADER_END = Buffer.from("\r\n\r\n");
const CRLF = Buffer.from("\r\n");
const METHOD_NAMES = new Set([
  "delete",
  "get",
  "head",
  "options",
  "post",
  "put",
  "patch",
]);
const UNSUPPORTED_OPTIONS = [
  "adapter",
  "cancelToken",
  "signal",
  "httpAgent",
  "httpsAgent",
  "proxy",
  "onUploadProgress",
  "onDownloadProgress",
  "transformRequest",
  "transformResponse",
];

class AxiosError extends Error {
  constructor(message, code, config, response, cause) {
    super(message);
    this.name = "AxiosError";
    this.code = code;
    this.config = config;
    this.isAxiosError = true;
    if (response !== undefined) {
      this.response = response;
    }
    if (cause !== undefined) {
      this.cause = cause;
    }
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, AxiosError);
    }
  }

  toJSON() {
    let config;
    if (this.config) {
      config = { ...this.config };
      if (config.auth) {
        config.auth = { ...config.auth, password: "[REDACTED]" };
      }
      if (config.headers && typeof config.headers === "object") {
        config.headers = { ...config.headers };
        for (const name of Object.keys(config.headers)) {
          if (["authorization", "proxy-authorization", "cookie"].includes(name.toLowerCase())) {
            config.headers[name] = "[REDACTED]";
          }
        }
      }
    }
    return {
      message: this.message,
      name: this.name,
      code: this.code,
      config,
      status: this.response && this.response.status,
    };
  }
}

function isAxiosError(error) {
  return Boolean(error && error.isAxiosError === true);
}

function createInterceptorManager() {
  let nextId = 0;
  const handlers = [];

  return {
    use(onFulfilled, onRejected, options) {
      if (onFulfilled !== undefined && typeof onFulfilled !== "function") {
        throw new TypeError("Interceptor fulfillment handler must be a function.");
      }
      if (onRejected !== undefined && typeof onRejected !== "function") {
        throw new TypeError("Interceptor rejection handler must be a function.");
      }
      const id = nextId;
      nextId += 1;
      handlers.push({
        id,
        onFulfilled,
        onRejected,
        runWhen: options && options.runWhen,
      });
      return id;
    },
    eject(id) {
      const handler = handlers.find((candidate) => candidate && candidate.id === id);
      if (handler) {
        handlers[handlers.indexOf(handler)] = null;
      }
    },
    clear() {
      handlers.length = 0;
    },
    snapshot(config) {
      return handlers.filter(
        (handler) => handler && (!handler.runWhen || handler.runWhen(config)),
      );
    },
  };
}

function headerObject(headers) {
  let source = headers || {};
  if (source && typeof source.toJSON === "function") {
    source = source.toJSON();
  }
  if (!source || typeof source !== "object" || Array.isArray(source)) {
    throw new TypeError("Axios config headers must be an object.");
  }
  return source;
}

function mergeConfig(defaults, config) {
  const merged = { ...defaults, ...config };
  merged.headers = {
    ...headerObject(defaults.headers),
    ...headerObject(config.headers),
  };
  if (defaults.params || config.params) {
    const defaultsAreObject =
      defaults.params && typeof defaults.params === "object" &&
      typeof defaults.params.append !== "function";
    const configIsObject =
      config.params && typeof config.params === "object" &&
      typeof config.params.append !== "function";
    merged.params = defaultsAreObject && configIsObject
      ? { ...defaults.params, ...config.params }
      : config.params === undefined
        ? defaults.params
        : config.params;
  }
  return merged;
}

function normalizeRequestInput(configOrUrl, config) {
  if (typeof configOrUrl === "string") {
    if (config !== undefined && (!config || typeof config !== "object" || Array.isArray(config))) {
      throw new TypeError("Axios request configuration must be an object.");
    }
    return { ...(config || {}), url: configOrUrl };
  }
  if (!configOrUrl || typeof configOrUrl !== "object" || Array.isArray(configOrUrl)) {
    throw new TypeError("Axios request requires a URL or configuration object.");
  }
  return { ...configOrUrl };
}

function encodeQueryComponent(value) {
  return encodeURIComponent(value).replace(/%20/g, "+");
}

function normalizeParamValue(value) {
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (value !== null && typeof value === "object") {
    return JSON.stringify(value);
  }
  return String(value);
}

function serializeParams(params, serializer) {
  if (serializer && typeof serializer.serialize === "function") {
    return serializer.serialize(params);
  }
  if (typeof serializer === "function") {
    return serializer(params);
  }
  if (params && typeof params.toString === "function" &&
      typeof params.append === "function") {
    return params.toString();
  }
  if (!params || typeof params !== "object") {
    throw new TypeError("Axios params must be an object or URLSearchParams.");
  }

  const entries = [];
  for (const key of Object.keys(params)) {
    const value = params[key];
    if (value === undefined || value === null) {
      continue;
    }
    const values = Array.isArray(value) ? value : [value];
    for (const item of values) {
      if (item === undefined || item === null) {
        continue;
      }
      const encodedKey = Array.isArray(value) ? `${key}[]` : key;
      entries.push(
        `${encodeQueryComponent(encodedKey)}=${encodeQueryComponent(normalizeParamValue(item))}`,
      );
    }
  }
  return entries.join("&");
}

function isAbsoluteUrl(value) {
  return /^[a-z][a-z\d+.-]*:\/\//i.test(value);
}

function resolveUrl(config) {
  let url = config.url;
  if (url === undefined || url === "") {
    url = config.baseURL;
  } else if (config.baseURL && typeof url === "string" && !isAbsoluteUrl(url)) {
    url = `${String(config.baseURL).replace(/\/+$/, "")}/${String(url).replace(/^\/+/, "")}`;
  }
  if (typeof url !== "string" || url.length === 0) {
    throw new TypeError("Axios config requires url or baseURL.");
  }

  let parsed;
  try {
    parsed = new URL(url);
  } catch (error) {
    throw new TypeError(`Invalid request URL: ${url}`);
  }
  if (parsed.protocol !== "https:") {
    throw new TypeError("The GmSSL Axios client supports HTTPS URLs only.");
  }
  if (parsed.username || parsed.password) {
    throw new TypeError("URL credentials are not supported; use the auth option.");
  }

  if (config.params !== undefined) {
    const serialized = serializeParams(config.params, config.paramsSerializer);
    if (typeof serialized !== "string") {
      throw new TypeError("paramsSerializer must return a string.");
    }
    if (serialized) {
      const current = parsed.search ? parsed.search.slice(1) : "";
      parsed.search = current
        ? `?${current}&${serialized.replace(/^\?/, "")}`
        : `?${serialized.replace(/^\?/, "")}`;
    }
  }
  parsed.hash = "";
  return parsed;
}

function normalizeHeaders(headers, method) {
  const source = headerObject(headers);

  const result = Object.create(null);
  const methodName = method.toLowerCase();
  for (const name of Object.keys(source)) {
    const value = source[name];
    const lowerName = name.toLowerCase();
    if (lowerName === "common" || METHOD_NAMES.has(lowerName)) {
      if (
        lowerName === "common" ||
        lowerName === methodName
      ) {
        if (value && typeof value === "object") {
          Object.assign(result, normalizeHeaders(value, method));
        }
      }
      continue;
    }
    if (value === undefined || value === null || value === false) {
      continue;
    }
    result[lowerName] = Array.isArray(value)
      ? value.map(String).join(", ")
      : String(value);
  }
  return result;
}

function validateHeader(name, value) {
  if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) {
    throw new TypeError(`Invalid HTTP header name: ${name}`);
  }
  if (/[\r\n]/.test(value)) {
    throw new TypeError(`Invalid HTTP header value for ${name}.`);
  }
}

function serializeRequestData(data) {
  if (data === undefined) {
    return { body: Buffer.alloc(0), hasBody: false };
  }
  if (Buffer.isBuffer(data)) {
    return { body: Buffer.from(data), hasBody: true };
  }
  if (typeof data === "string") {
    return { body: Buffer.from(data, "utf8"), hasBody: true };
  }
  if (data instanceof Uint8Array) {
    return {
      body: Buffer.from(data.buffer, data.byteOffset, data.byteLength),
      hasBody: true,
    };
  }
  if (typeof ArrayBuffer !== "undefined" && ArrayBuffer.isView(data)) {
    return {
      body: Buffer.from(data.buffer, data.byteOffset, data.byteLength),
      hasBody: true,
    };
  }
  if (typeof ArrayBuffer !== "undefined" && data instanceof ArrayBuffer) {
    return { body: Buffer.from(data), hasBody: true };
  }
  if (
    typeof URLSearchParams !== "undefined" &&
    data instanceof URLSearchParams
  ) {
    return {
      body: Buffer.from(data.toString(), "utf8"),
      hasBody: true,
      contentType: "application/x-www-form-urlencoded;charset=utf-8",
    };
  }
  if (typeof data === "object") {
    if (
      typeof data.pipe === "function" ||
      typeof data.getHeaders === "function" ||
      typeof data.getReader === "function" ||
      typeof data.then === "function" ||
      Object.prototype.toString.call(data) === "[object FormData]"
    ) {
      throw new TypeError("Stream and FormData request bodies are not supported.");
    }
    const json = JSON.stringify(data);
    if (typeof json !== "string") {
      throw new TypeError("Axios data could not be serialized as JSON.");
    }
    return {
      body: Buffer.from(json, "utf8"),
      hasBody: true,
      isJson: true,
    };
  }
  throw new TypeError("Axios data must be a string, byte array, or JSON-serializable value.");
}

function buildRequest(config) {
  for (const option of UNSUPPORTED_OPTIONS) {
    if (config[option] !== undefined) {
      throw new TypeError(`Axios config option "${option}" is not supported by this transport.`);
    }
  }

  const parsedUrl = resolveUrl(config);
  const method = String(config.method || "get").toUpperCase();
  if (!/^[A-Z]+$/.test(method)) {
    throw new TypeError("Axios config method must be a valid HTTP token.");
  }

  const port = config.port === undefined
    ? Number(parsedUrl.port || 443)
    : Number(config.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new TypeError("Axios config port must be an integer between 1 and 65535.");
  }
  const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");
  const formattedHost = hostname.indexOf(":") >= 0 ? `[${hostname}]` : hostname;
  const hostHeader = `${formattedHost}${port === 443 ? "" : `:${port}`}`;

  const serialized = serializeRequestData(config.data);
  const maxBodyLength = config.maxBodyLength === undefined
    ? MAX_NATIVE_BYTES
    : config.maxBodyLength;
  if (
    !Number.isInteger(maxBodyLength) ||
    maxBodyLength < 0 ||
    maxBodyLength > MAX_NATIVE_BYTES
  ) {
    throw new TypeError(`maxBodyLength must be an integer between 0 and ${MAX_NATIVE_BYTES}.`);
  }
  if (serialized.body.length > maxBodyLength) {
    throw new RangeError(`Request body exceeds maxBodyLength (${maxBodyLength} bytes).`);
  }

  const keepAlive = config.keepAlive === undefined ? true : config.keepAlive;
  if (typeof keepAlive !== "boolean") {
    throw new TypeError("Axios keepAlive must be a boolean.");
  }
  const maxIdleConnections = config.maxIdleConnections === undefined
    ? DEFAULT_MAX_IDLE_CONNECTIONS
    : config.maxIdleConnections;
  if (
    !Number.isInteger(maxIdleConnections) ||
    maxIdleConnections < 0 ||
    maxIdleConnections > MAX_IDLE_CONNECTIONS
  ) {
    throw new TypeError(
      `maxIdleConnections must be an integer between 0 and ${MAX_IDLE_CONNECTIONS}.`,
    );
  }
  const keepAliveTimeout = config.keepAliveTimeout === undefined
    ? DEFAULT_KEEP_ALIVE_TIMEOUT_MS
    : config.keepAliveTimeout;
  if (
    !Number.isInteger(keepAliveTimeout) ||
    keepAliveTimeout < 1 ||
    keepAliveTimeout > MAX_KEEP_ALIVE_TIMEOUT_MS
  ) {
    throw new TypeError(
      `keepAliveTimeout must be an integer between 1 and ${MAX_KEEP_ALIVE_TIMEOUT_MS} milliseconds.`,
    );
  }

  const headers = normalizeHeaders(config.headers, method);
  if (!headers.host) {
    headers.host = hostHeader;
  }
  if (!headers.accept) {
    headers.accept = "application/json, text/plain, */*";
  }
  if (!headers["accept-encoding"]) {
    headers["accept-encoding"] = typeof zlib.createBrotliDecompress === "function"
      ? "gzip, deflate, br"
      : "gzip, deflate";
  }
  headers.connection = keepAlive ? "keep-alive" : "close";
  if (serialized.isJson && !headers["content-type"]) {
    headers["content-type"] = "application/json";
  }
  if (serialized.contentType && !headers["content-type"]) {
    headers["content-type"] = serialized.contentType;
  }
  if (serialized.hasBody) {
    headers["content-length"] = String(serialized.body.length);
  } else {
    delete headers["content-length"];
  }
  if (headers["transfer-encoding"]) {
    throw new TypeError("Transfer-Encoding request bodies are not supported.");
  }

  if (config.auth !== undefined) {
    if (
      !config.auth ||
      typeof config.auth.username !== "string" ||
      typeof config.auth.password !== "string"
    ) {
      throw new TypeError("Axios config auth requires string username and password.");
    }
    if (!headers.authorization) {
      headers.authorization = `Basic ${Buffer.from(
        `${config.auth.username}:${config.auth.password}`,
        "utf8",
      ).toString("base64")}`;
    }
  }

  const requestTarget = `${parsedUrl.pathname || "/"}${parsedUrl.search}`;
  const headerLines = [];
  for (const name of Object.keys(headers)) {
    const value = headers[name];
    validateHeader(name, value);
    headerLines.push(`${name}: ${value}\r\n`);
  }
  const header = Buffer.from(
    `${method} ${requestTarget} HTTP/1.1\r\n${headerLines.join("")}\r\n`,
    "latin1",
  );
  const requestData = Buffer.concat([header, serialized.body]);
  if (requestData.length > MAX_NATIVE_BYTES) {
    throw new RangeError(`Request exceeds the native ${MAX_NATIVE_BYTES}-byte limit.`);
  }

  const timeout = config.timeout === undefined ? DEFAULT_TIMEOUT_MS : config.timeout;
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 120000) {
    throw new TypeError("Axios timeout must be an integer between 1 and 120000 milliseconds.");
  }
  if (
    config.responseType !== undefined &&
    !["json", "text", "arraybuffer"].includes(config.responseType)
  ) {
    throw new TypeError(`Unsupported responseType "${config.responseType}".`);
  }
  if (config.responseEncoding !== undefined) {
    try {
      Buffer.alloc(0).toString(config.responseEncoding);
    } catch (error) {
      throw new TypeError(`Unsupported responseEncoding "${config.responseEncoding}".`);
    }
  }
  if (config.decompress !== undefined && typeof config.decompress !== "boolean") {
    throw new TypeError("Axios decompress must be a boolean.");
  }
  if (
    config.validateStatus !== undefined &&
    config.validateStatus !== null &&
    typeof config.validateStatus !== "function"
  ) {
    throw new TypeError("validateStatus must be a function or null.");
  }

  const nativeOptions = {
    profile: config.profile || "tlcp",
    host: hostname,
    port,
    serverName: config.serverName || hostname,
    data: requestData,
    timeoutMs: timeout,
    keepAlive,
    maxIdleConnections,
    idleTimeoutMs: keepAliveTimeout,
  };
  if (config.caCert !== undefined) {
    nativeOptions.caCert = config.caCert;
  }
  if (config.caDirectory !== undefined) {
    nativeOptions.caDirectory = config.caDirectory;
  }
  for (const name of ["cipherSuite", "cipherSuites"]) {
    if (config[name] !== undefined) {
      nativeOptions[name] = config[name];
    }
  }

  return { method, parsedUrl, nativeOptions };
}

function appendHeader(headers, name, value) {
  const normalizedName = name.toLowerCase();
  if (headers[normalizedName] === undefined) {
    headers[normalizedName] = value;
  } else if (normalizedName === "set-cookie") {
    headers[normalizedName] = Array.isArray(headers[normalizedName])
      ? headers[normalizedName].concat(value)
      : [headers[normalizedName], value];
  } else {
    headers[normalizedName] = `${headers[normalizedName]}, ${value}`;
  }
}

function parseHeaderLines(lines) {
  const headers = Object.create(null);
  let previousName;
  for (const line of lines) {
    if (/^[ \t]/.test(line) && previousName) {
      const current = headers[previousName];
      headers[previousName] = `${Array.isArray(current) ? current.join(", ") : current} ${line.trim()}`;
      continue;
    }
    const separator = line.indexOf(":");
    if (separator <= 0) {
      throw new Error("Malformed HTTP response header.");
    }
    previousName = line.slice(0, separator).toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(previousName)) {
      throw new Error("Malformed HTTP response header name.");
    }
    appendHeader(headers, previousName, line.slice(separator + 1).trim());
  }
  return headers;
}

function decodeChunkedBody(raw, offset) {
  const chunks = [];
  let position = offset;
  let total = 0;
  for (;;) {
    const lineEnd = raw.indexOf(CRLF, position);
    if (lineEnd < 0) {
      throw new Error("Truncated chunked HTTP response.");
    }
    const sizeLine = raw.toString("ascii", position, lineEnd);
    const sizeText = sizeLine.split(";", 1)[0].trim();
    if (!/^[0-9a-f]+$/i.test(sizeText)) {
      throw new Error("Invalid chunk size in HTTP response.");
    }
    const size = parseInt(sizeText, 16);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new Error("Invalid chunk size in HTTP response.");
    }
    position = lineEnd + CRLF.length;
    if (size === 0) {
      if (raw[position] === 13 && raw[position + 1] === 10) {
        return Buffer.concat(chunks, total);
      }
      const trailerEnd = raw.indexOf(HEADER_END, position);
      if (trailerEnd < 0) {
        throw new Error("Truncated HTTP response trailers.");
      }
      return Buffer.concat(chunks, total);
    }
    if (position + size + CRLF.length > raw.length) {
      throw new Error("Truncated chunk data in HTTP response.");
    }
    chunks.push(raw.subarray(position, position + size));
    total += size;
    position += size;
    if (raw[position] !== 13 || raw[position + 1] !== 10) {
      throw new Error("Invalid chunk terminator in HTTP response.");
    }
    position += CRLF.length;
  }
}

function parseHttpResponse(raw, method) {
  if (!Buffer.isBuffer(raw)) {
    raw = Buffer.from(raw);
  }
  let offset = 0;
  for (;;) {
    const headerEnd = raw.indexOf(HEADER_END, offset);
    if (headerEnd < 0) {
      throw new Error("Malformed HTTP response: header terminator is missing.");
    }
    const lines = raw.toString("latin1", offset, headerEnd).split("\r\n");
    const statusLine = lines.shift();
    const match = /^HTTP\/1\.[01]\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
    if (!match) {
      throw new Error("Malformed HTTP response status line.");
    }
    const status = Number(match[1]);
    if (status < 100 || status > 599) {
      throw new Error("Invalid HTTP response status code.");
    }
    const headers = parseHeaderLines(lines);
    const bodyOffset = headerEnd + HEADER_END.length;
    if (status >= 100 && status < 200 && status !== 101) {
      offset = bodyOffset;
      continue;
    }

    let body;
    if (method === "HEAD" || status === 204 || status === 205 || status === 304 || status === 101) {
      body = Buffer.alloc(0);
    } else if (
      headers["transfer-encoding"] &&
      /(?:^|,)\s*chunked\s*(?:,|$)/i.test(headers["transfer-encoding"])
    ) {
      body = decodeChunkedBody(raw, bodyOffset);
      delete headers["transfer-encoding"];
      delete headers["content-length"];
    } else if (headers["content-length"] !== undefined) {
      const contentLength = Number(headers["content-length"]);
      if (!Number.isSafeInteger(contentLength) || contentLength < 0) {
        throw new Error("Invalid Content-Length in HTTP response.");
      }
      if (bodyOffset + contentLength > raw.length) {
        throw new Error("Truncated HTTP response body.");
      }
      body = raw.subarray(bodyOffset, bodyOffset + contentLength);
    } else {
      body = raw.subarray(bodyOffset);
    }

    return {
      status,
      statusText: match[2] || "",
      headers,
      body,
    };
  }
}

function decompressBody(body, headers, maxLength) {
  const encoding = headers["content-encoding"];
  if (!encoding || encoding.toLowerCase() === "identity") {
    return Promise.resolve(body);
  }
  const encodings = encoding.split(",").map((part) => part.trim().toLowerCase()).reverse();
  let current = Promise.resolve(body);
  for (const item of encodings) {
    current = current.then(
      (input) =>
        new Promise((resolve, reject) => {
          let decoder;
          try {
            if (item === "gzip" || item === "x-gzip") {
              decoder = zlib.createGunzip();
            } else if (item === "deflate") {
              decoder = zlib.createInflate();
            } else if (item === "identity") {
              resolve(input);
              return;
            } else if (item === "br" && typeof zlib.createBrotliDecompress === "function") {
              decoder = zlib.createBrotliDecompress();
            } else {
              reject(new Error(`Unsupported HTTP content encoding: ${item}`));
              return;
            }
          } catch (error) {
            reject(error);
            return;
          }

          const chunks = [];
          let total = 0;
          decoder.on("data", (chunk) => {
            total += chunk.length;
            if (total > maxLength) {
              decoder.destroy(new Error(`Response exceeds maxContentLength (${maxLength} bytes).`));
              return;
            }
            chunks.push(chunk);
          });
          decoder.once("error", reject);
          decoder.once("end", () => resolve(Buffer.concat(chunks, total)));
          decoder.end(input);
        }),
    );
  }
  return current.then((result) => {
    delete headers["content-encoding"];
    delete headers["content-length"];
    return result;
  });
}

function transformResponseBody(body, config) {
  const responseType = config.responseType;
  if (responseType === "arraybuffer") {
    return body;
  }
  if (responseType !== undefined && responseType !== "json" && responseType !== "text") {
    throw new TypeError(`Unsupported responseType "${responseType}".`);
  }
  let text;
  try {
    text = body.toString(config.responseEncoding || "utf8");
  } catch (error) {
    throw new TypeError(`Unsupported responseEncoding "${config.responseEncoding}".`);
  }
  if (responseType === "text" || text.length === 0) {
    return text;
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    if (responseType === "json") {
      throw new Error("Response body is not valid JSON.");
    }
    return text;
  }
}

function validateRedirectLimit(value) {
  if (!Number.isInteger(value) || value < 0 || value > 21) {
    throw new TypeError("maxRedirects must be an integer between 0 and 21.");
  }
}

function removeSensitiveHeaders(headers) {
  const copy = {};
  for (const name of Object.keys(headers)) {
    if (!["authorization", "proxy-authorization", "cookie", "host"].includes(name.toLowerCase())) {
      copy[name] = headers[name];
    }
  }
  return copy;
}

function createAxiosInstance(transport, initialDefaults) {
  if (
    initialDefaults !== undefined &&
    (!initialDefaults || typeof initialDefaults !== "object" || Array.isArray(initialDefaults))
  ) {
    throw new TypeError("Axios instance defaults must be an object.");
  }
  const initialHeaders = initialDefaults && initialDefaults.headers;
  const initialHeaderObject = initialHeaders === undefined
    ? {}
    : headerObject(initialHeaders);
  const defaultKeepAlive = !transport || transport.supportsConnectionPool !== false;
  const defaults = {
    profile: "tlcp",
    timeout: DEFAULT_TIMEOUT_MS,
    keepAlive: defaultKeepAlive,
    maxIdleConnections: DEFAULT_MAX_IDLE_CONNECTIONS,
    keepAliveTimeout: DEFAULT_KEEP_ALIVE_TIMEOUT_MS,
    maxContentLength: MAX_NATIVE_BYTES,
    maxBodyLength: MAX_NATIVE_BYTES,
    maxRedirects: 21,
    decompress: true,
    ...(initialDefaults || {}),
  };
  defaults.headers = {
    Accept: "application/json, text/plain, */*",
    "Accept-Encoding":
      typeof zlib.createBrotliDecompress === "function"
        ? "gzip, deflate, br"
        : "gzip, deflate",
    ...initialHeaderObject,
  };

  const requestInterceptors = createInterceptorManager();
  const responseInterceptors = createInterceptorManager();

  async function send(config, redirectCount) {
    validateRedirectLimit(config.maxRedirects);
    const maxContentLength = config.maxContentLength === undefined
      ? MAX_NATIVE_BYTES
      : config.maxContentLength;
    if (
      !Number.isInteger(maxContentLength) ||
      maxContentLength < 0 ||
      maxContentLength > MAX_NATIVE_BYTES
    ) {
      throw new TypeError(
        `maxContentLength must be an integer between 0 and ${MAX_NATIVE_BYTES}.`,
      );
    }
    const prepared = buildRequest(config);
    let nativeResponse;
    try {
      nativeResponse = await transport(prepared.nativeOptions);
    } catch (error) {
      if (isAxiosError(error)) {
        throw error;
      }
      throw new AxiosError(
        error && error.message ? error.message : "Network request failed.",
        error && error.code ? error.code : "ERR_NETWORK",
        config,
        undefined,
        error,
      );
    }

    let parsed;
    try {
      parsed = parseHttpResponse(nativeResponse.data, prepared.method);
    } catch (error) {
      throw new AxiosError(error.message, "ERR_BAD_RESPONSE", config, undefined, error);
    }

    const location = parsed.headers.location;
    const redirectStatus = [301, 302, 303, 307, 308].includes(parsed.status);
    if (redirectStatus && location && config.maxRedirects > redirectCount) {
      let nextUrl;
      try {
        nextUrl = new URL(
          Array.isArray(location) ? location[0] : location,
          prepared.parsedUrl,
        );
      } catch (error) {
        throw new AxiosError(
          "Invalid redirect URL.",
          "ERR_FR_REDIRECTION_FAILURE",
          config,
          undefined,
          error,
        );
      }
      if (nextUrl.protocol !== "https:") {
        throw new AxiosError(
          "Refusing to follow an HTTPS redirect to a non-HTTPS URL.",
          "ERR_FR_REDIRECTION_FAILURE",
          config,
        );
      }
      const crossOrigin = nextUrl.origin !== prepared.parsedUrl.origin;
      const nextConfig = {
        ...config,
        url: nextUrl.toString(),
        baseURL: undefined,
        port: undefined,
        headers: crossOrigin ? removeSensitiveHeaders(config.headers || {}) : config.headers,
      };
      if (crossOrigin) {
        nextConfig.auth = undefined;
      }
      if (
        parsed.status === 303 ||
        ((parsed.status === 301 || parsed.status === 302) && prepared.method === "POST")
      ) {
        nextConfig.method = prepared.method === "HEAD" ? "head" : "get";
        nextConfig.data = undefined;
        const headers = { ...(nextConfig.headers || {}) };
        for (const name of Object.keys(headers)) {
          if (["content-length", "content-type"].includes(name.toLowerCase())) {
            delete headers[name];
          }
        }
        nextConfig.headers = headers;
      }
      return send(nextConfig, redirectCount + 1);
    }
    if (redirectStatus && location && redirectCount > 0) {
      throw new AxiosError(
        "Maximum number of redirects exceeded.",
        "ERR_FR_TOO_MANY_REDIRECTS",
        config,
      );
    }

    let body;
    try {
      body = config.decompress === false
        ? parsed.body
        : await decompressBody(parsed.body, parsed.headers, maxContentLength);
    } catch (error) {
      throw new AxiosError(error.message, "ERR_BAD_RESPONSE", config, undefined, error);
    }
    if (body.length > maxContentLength) {
      throw new AxiosError(
        `Response exceeds maxContentLength (${maxContentLength} bytes).`,
        "ERR_BAD_RESPONSE",
        config,
      );
    }

    let data;
    try {
      data = transformResponseBody(body, config);
    } catch (error) {
      throw new AxiosError(error.message, "ERR_BAD_RESPONSE", config, undefined, error);
    }

    const response = {
      data,
      status: parsed.status,
      statusText: parsed.statusText,
      headers: parsed.headers,
      config,
      request: {
        url: prepared.parsedUrl.toString(),
        host: prepared.nativeOptions.host,
        port: prepared.nativeOptions.port,
      },
      protocol: nativeResponse.protocol,
      cipherSuite: nativeResponse.cipherSuite,
      attemptedCipherSuites: nativeResponse.attemptedCipherSuites,
      connectionReused: nativeResponse.connectionReused === true,
      connectionId: typeof nativeResponse.connectionId === "number"
        ? nativeResponse.connectionId
        : 0,
      connectionPool:
        nativeResponse.connectionPool && typeof nativeResponse.connectionPool === "object"
          ? { ...nativeResponse.connectionPool }
          : {
              enabled: false,
              idleConnections: 0,
              activeConnections: 0,
              totalConnections: 0,
              idleConnectionsForKey: 0,
              maxIdleConnections: config.maxIdleConnections,
              idleTimeoutMs: config.keepAliveTimeout,
            },
    };

    const validateStatus = config.validateStatus;
    if (
      validateStatus !== null &&
      validateStatus !== undefined &&
      typeof validateStatus !== "function"
    ) {
      throw new TypeError("validateStatus must be a function or null.");
    }
    const accepted = validateStatus
      ? validateStatus(response.status)
      : response.status >= 200 && response.status < 300;
    if (!accepted) {
      throw new AxiosError(
        `Request failed with status code ${response.status}`,
        response.status >= 500 ? "ERR_BAD_RESPONSE" : "ERR_BAD_REQUEST",
        config,
        response,
      );
    }
    return response;
  }

  function request(configOrUrl, config) {
    let merged;
    try {
      merged = mergeConfig(defaults, normalizeRequestInput(configOrUrl, config));
    } catch (error) {
      return Promise.reject(error);
    }

    let chain = Promise.resolve(merged);
    const requestHandlers = requestInterceptors.snapshot(merged);
    for (let index = requestHandlers.length - 1; index >= 0; index -= 1) {
      const handler = requestHandlers[index];
      chain = chain.then(handler.onFulfilled, handler.onRejected);
    }
    chain = chain.then((requestConfig) => send(requestConfig, 0));
    for (const handler of responseInterceptors.snapshot(merged)) {
      chain = chain.then(handler.onFulfilled, handler.onRejected);
    }
    return chain;
  }

  function instance(configOrUrl, config) {
    return request(configOrUrl, config);
  }

  instance.request = request;
  instance.defaults = defaults;
  instance.interceptors = {
    request: requestInterceptors,
    response: responseInterceptors,
  };
  instance.AxiosError = AxiosError;
  instance.isAxiosError = isAxiosError;
  instance.all = (promises) => Promise.all(promises);
  instance.spread = (callback) => (values) => callback(...values);
  instance.create = (config) => createAxiosInstance(transport, mergeConfig(defaults, config || {}));
  instance.getUri = (config) => {
    const merged = mergeConfig(defaults, config || {});
    return resolveUrl(merged).toString();
  };

  for (const method of ["delete", "get", "head", "options"]) {
    instance[method] = (url, config) => request({ ...(config || {}), url, method });
  }
  for (const method of ["post", "put", "patch"]) {
    instance[method] = (url, data, config) =>
      request({ ...(config || {}), url, method, data });
  }

  return instance;
}

module.exports = { AxiosError, createAxiosInstance, isAxiosError, parseHttpResponse };
