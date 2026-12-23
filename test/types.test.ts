import {
  axios,
  clearCaCache,
  clearConnectionPool,
  create,
  isAxiosError,
  probe,
  request,
  RequestDebugger,
  type AxiosRequestConfig,
  type AxiosResponse,
  type ConnectionPoolInfo,
  type ProbeResult,
} from "..";

const legacy = request({
  profile: "tlcp",
  host: "localhost",
  data: "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
  keepAlive: true,
  maxIdleConnections: 4,
  idleTimeoutMs: 10000,
});
const probeResult: Promise<ProbeResult> = probe({
  host: "localhost",
  caDirectory: "./certs/trusted-roots",
});
const config: AxiosRequestConfig<{ name: string }> = {
  baseURL: "https://localhost",
  profile: "tls13",
  timeout: 5000,
  keepAlive: true,
  maxIdleConnections: 4,
  keepAliveTimeout: 10000,
};
const instance = axios.create(config);
instance.interceptors.request.use((requestConfig) => requestConfig);
instance.interceptors.response.use((axiosResponse) => axiosResponse);
const response: Promise<AxiosResponse<{ ok: boolean }, { name: string }>> =
  instance.post<{ ok: boolean }, { name: string }>("/api", { name: "sample" });
const getResponse = axios.get<string>("https://localhost/health", { responseType: "text" });
const connectionPoolInfo: Promise<ConnectionPoolInfo> =
  getResponse.then((value) => value.connectionPool);
const connectionId: Promise<number> =
  getResponse.then((value) => value.connectionId);
const callableResponse = axios<{ active: boolean }>({
  url: "https://localhost/status",
  responseType: "json",
});
const secondInstance = create({ baseURL: "https://localhost" });
const isError = isAxiosError(new Error("sample"));
const combined = axios.all([response, getResponse]);
const clearCache: () => Promise<void> = clearCaCache;
const clearPool: () => void = clearConnectionPool;
const requestDebugger: RequestDebugger = new RequestDebugger({ checkTcp: false });

void legacy;
void probeResult;
void response;
void getResponse;
void connectionPoolInfo;
void connectionId;
void callableResponse;
void secondInstance;
void isError;
void combined;
void clearCache;
void clearPool;
void requestDebugger;
