"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const zlib = require("zlib");
const { AxiosError, createAxiosInstance, isAxiosError, parseHttpResponse } = require("../src/axios");

function nativeResponse(raw, protocol) {
  const cipherSuite = "TLS_SM4_GCM_SM3";
  return {
    data: Buffer.from(raw),
    protocol: protocol || "TLS 1.3",
    cipherSuite,
    attemptedCipherSuites: [cipherSuite],
  };
}

test("Axios GET serializes URL params and maps TLS options into a response", async () => {
  let nativeOptions;
  const client = createAxiosInstance(async (options) => {
    nativeOptions = options;
    return nativeResponse(
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{\"ok\":1}",
    );
  }, {
    baseURL: "https://example.test/api",
    profile: "tls13",
    caCert: "trusted-roots.pem",
  });

  const response = await client.get("/v1?existing=1", {
    params: { q: "hello world", tags: ["a", "b"] },
    headers: { "X-Request": "test" },
  });

  assert.deepEqual(response.data, { ok: 1 });
  assert.equal(response.status, 200);
  assert.equal(response.protocol, "TLS 1.3");
  assert.equal(response.headers["content-type"], "application/json");
  assert.equal(nativeOptions.profile, "tls13");
  assert.equal(nativeOptions.host, "example.test");
  assert.equal(nativeOptions.caCert, "trusted-roots.pem");
  const requestText = nativeOptions.data.toString("latin1");
  assert.match(requestText, /^GET \/api\/v1\?existing=1&q=hello\+world&tags%5B%5D=a&tags%5B%5D=b HTTP\/1\.1\r\n/);
  assert.match(requestText, /x-request: test\r\n/i);
});

test("Axios POST serializes JSON and rejects bad HTTP statuses with AxiosError", async () => {
  const calls = [];
  const client = createAxiosInstance(async (options) => {
    calls.push(options);
    return calls.length === 1
      ? nativeResponse("HTTP/1.1 201 Created\r\nContent-Length: 7\r\n\r\ncreated")
      : nativeResponse("HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 21\r\n\r\n{\"message\":\"missing\"}");
  });

  const created = await client.post("https://example.test/items", { name: "item" }, {
    responseType: "text",
  });
  const requestText = calls[0].data.toString("latin1");
  assert.match(requestText, /^POST \/items HTTP\/1\.1\r\n/);
  assert.match(requestText, /content-type: application\/json\r\n/);
  assert.match(requestText, /content-length: 15\r\n/);
  assert.match(requestText, /\r\n\r\n\{"name":"item"\}$/);
  assert.equal(created.data, "created");

  await assert.rejects(
    client.get("https://example.test/missing"),
    (error) => {
      assert.ok(error instanceof AxiosError);
      assert.equal(error.response.status, 404);
      assert.equal(error.response.data.message, "missing");
      assert.equal(isAxiosError(error), true);
      return true;
    },
  );
});

test("Axios follows HTTPS redirects and parses chunked response bodies", async () => {
  let calls = 0;
  const client = createAxiosInstance(async (options) => {
    calls += 1;
    if (calls === 1) {
      return nativeResponse("HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n");
    }
    assert.match(options.data.toString("latin1"), /^GET \/final HTTP\/1\.1\r\n/);
    return nativeResponse(
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
    );
  });

  const response = await client.get("https://example.test/start", { responseType: "text" });
  assert.equal(calls, 2);
  assert.equal(response.data, "Wikipedia");
  assert.equal(response.headers["transfer-encoding"], undefined);
});

test("Axios decompresses compressed responses and encodes URLSearchParams bodies", async () => {
  const compressed = zlib.gzipSync(Buffer.from('{"ok":true}', "utf8"));
  const client = createAxiosInstance(async (options) => {
    const requestText = options.data.toString("latin1");
    assert.match(requestText, /content-type: application\/x-www-form-urlencoded;charset=utf-8\r\n/);
    assert.match(requestText, /\r\n\r\nname=sample\+user$/);
    return {
      ...nativeResponse(""),
      data: Buffer.concat([
        Buffer.from(
          `HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${compressed.length}\r\n\r\n`,
          "latin1",
        ),
        compressed,
      ]),
    };
  });

  const response = await client.post(
    "https://example.test/submit",
    new URLSearchParams("name=sample%20user"),
  );
  assert.deepEqual(response.data, { ok: true });
  assert.equal(response.headers["content-encoding"], undefined);
  assert.equal(response.headers["content-length"], undefined);
});

test("Axios instances merge defaults and run interceptors in Axios order", async () => {
  const events = [];
  const client = createAxiosInstance(async () =>
    nativeResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
  );
  client.defaults.baseURL = "https://example.test";
  client.interceptors.request.use((config) => {
    events.push("request-1");
    return config;
  });
  client.interceptors.request.use((config) => {
    events.push("request-2");
    return config;
  });
  client.interceptors.response.use((response) => {
    events.push("response-1");
    return response;
  });
  client.interceptors.response.use((response) => {
    events.push("response-2");
    return response;
  });

  const response = await client.get("/instance", { responseType: "text" });
  assert.equal(response.data, "ok");
  assert.deepEqual(events, ["request-2", "request-1", "response-1", "response-2"]);

  const isolated = client.create({ baseURL: "https://other.example" });
  assert.equal(isolated.defaults.baseURL, "https://other.example");
  assert.notEqual(isolated.interceptors.request, client.interceptors.request);
});

test("Axios uses HTTP/1.1 keep-alive and forwards pooling settings by default", async () => {
  let nativeOptions;
  const poolInfo = {
    enabled: true,
    idleConnections: 1,
    activeConnections: 0,
    totalConnections: 1,
    idleConnectionsForKey: 1,
    maxIdleConnections: 8,
    idleTimeoutMs: 30000,
  };
  const client = createAxiosInstance(async (options) => {
    nativeOptions = options;
    return {
      ...nativeResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
      connectionReused: true,
      connectionId: 42,
      connectionPool: poolInfo,
    };
  });

  const response = await client.get("https://example.test/pooled", {
    responseType: "text",
  });
  assert.equal(response.data, "ok");
  assert.equal(response.connectionReused, true);
  assert.equal(response.connectionId, 42);
  assert.deepEqual(response.connectionPool, poolInfo);
  const requestText = nativeOptions.data.toString("latin1");
  assert.match(requestText, /connection: keep-alive\r\n/i);
  assert.equal(nativeOptions.keepAlive, true);
  assert.equal(nativeOptions.maxIdleConnections, 8);
  assert.equal(nativeOptions.idleTimeoutMs, 30000);
});

test("Axios can disable keep-alive and validates pooling options", async () => {
  let nativeOptions;
  const client = createAxiosInstance(async (options) => {
    nativeOptions = options;
    return nativeResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
  });

  await client.get("https://example.test/close", {
    keepAlive: false,
    responseType: "text",
  });
  assert.equal(nativeOptions.keepAlive, false);
  assert.match(nativeOptions.data.toString("latin1"), /connection: close\r\n/i);

  await client.get("https://example.test/custom", {
    keepAlive: true,
    maxIdleConnections: 2,
    keepAliveTimeout: 1500,
    responseType: "text",
  });
  assert.equal(nativeOptions.keepAlive, true);
  assert.equal(nativeOptions.maxIdleConnections, 2);
  assert.equal(nativeOptions.idleTimeoutMs, 1500);

  await assert.rejects(
    client.get("https://example.test/", { keepAlive: "yes" }),
    /keepAlive must be a boolean/,
  );
  await assert.rejects(
    client.get("https://example.test/", { maxIdleConnections: 300 }),
    /maxIdleConnections must be an integer/,
  );
  await assert.rejects(
    client.get("https://example.test/", { keepAliveTimeout: 0 }),
    /keepAliveTimeout must be an integer/,
  );
});

test("Axios falls back to connection close when the transport lacks pooling", async () => {
  let nativeOptions;
  const transport = async (options) => {
    nativeOptions = options;
    return nativeResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
  };
  transport.supportsConnectionPool = false;
  const client = createAxiosInstance(transport);

  await client.get("https://example.test/", { responseType: "text" });
  assert.equal(nativeOptions.keepAlive, false);
  assert.match(nativeOptions.data.toString("latin1"), /connection: close\r\n/i);
});

test("Axios strips credentials on cross-origin redirects", async () => {
  const requests = [];
  const client = createAxiosInstance(async (options) => {
    requests.push(options.data.toString("latin1"));
    return requests.length === 1
      ? nativeResponse("HTTP/1.1 302 Found\r\nLocation: https://other.example/final\r\nContent-Length: 0\r\n\r\n")
      : nativeResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
  });

  await client.get("https://example.test/start", {
    auth: { username: "user", password: "secret" },
    headers: { Cookie: "session=secret", Authorization: "Bearer token" },
    responseType: "text",
  });
  assert.match(requests[0], /authorization: Bearer token\r\n/i);
  assert.match(requests[0], /cookie: session=secret\r\n/i);
  assert.doesNotMatch(requests[1], /authorization:|cookie:/i);
  assert.match(requests[1], /host: other\.example\r\n/i);
});

test("rejects unsupported transport options and malformed HTTP responses", async () => {
  const client = createAxiosInstance(async () => nativeResponse("not HTTP"));
  await assert.rejects(
    client.get("https://example.test", { signal: {} }),
    /"signal" is not supported/,
  );
  await assert.rejects(
    client.get("https://example.test"),
    (error) => error.code === "ERR_BAD_RESPONSE",
  );
  assert.throws(
    () => parseHttpResponse(Buffer.from("HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n"), "GET"),
    /Malformed HTTP response header/,
  );
});
