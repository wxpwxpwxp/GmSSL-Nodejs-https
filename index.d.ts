export type TransportProfile = "tlcp" | "tls12" | "tls13";
export type AxiosMethod =
  | "delete"
  | "get"
  | "head"
  | "options"
  | "post"
  | "put"
  | "patch";
export type AxiosHeaderValue =
  | string
  | number
  | boolean
  | readonly (string | number | boolean)[]
  | undefined;

export interface AxiosSearchParams {
  append(name: string, value: string): unknown;
  toString(): string;
}

export type AxiosParams = Record<string, unknown> | AxiosSearchParams;
export type AxiosResolved<T> = T extends PromiseLike<infer Value> ? AxiosResolved<Value> : T;

export interface CipherSuiteOptions {
  cipherSuite?: string;
  cipherSuites?: string | string[];
}

export interface LegacyRequestOptions extends CipherSuiteOptions {
  profile: TransportProfile;
  host: string;
  port?: number;
  serverName?: string;
  caCert?: string;
  caDirectory?: string;
  data: string | Uint8Array;
  timeoutMs?: number;
  keepAlive?: boolean;
  maxIdleConnections?: number;
  idleTimeoutMs?: number;
}

export interface ProbeOptions extends CipherSuiteOptions {
  host: string;
  port?: number;
  serverName?: string;
  caCert?: string;
  caDirectory?: string;
  timeoutMs?: number;
}

export interface ProbeAttempt {
  profile: TransportProfile;
  protocol: string;
  cipherSuite: string;
  supported: boolean;
  negotiatedProtocol?: string;
  negotiatedCipherSuite?: string;
  error?: string;
}

export interface ProbeResult {
  host: string;
  port: number;
  serverName: string;
  protocols: string[];
  cipherSuites: string[];
  attempts: ProbeAttempt[];
}

export interface ConnectionPoolInfo {
  enabled: boolean;
  idleConnections: number;
  activeConnections: number;
  totalConnections: number;
  idleConnectionsForKey: number;
  maxIdleConnections: number;
  idleTimeoutMs: number;
}

export interface NativeResponse {
  data: Uint8Array;
  protocol: string;
  cipherSuite: string;
  attemptedCipherSuites: string[];
  connectionReused: boolean;
  connectionId: number;
  connectionPool: ConnectionPoolInfo;
}

export interface AxiosRequestConfig<D = unknown> extends CipherSuiteOptions {
  url?: string;
  method?: AxiosMethod | string;
  baseURL?: string;
  headers?: Record<string, AxiosHeaderValue>;
  params?: AxiosParams;
  paramsSerializer?:
    | ((params: AxiosParams) => string)
    | {
        serialize?: (params: AxiosParams) => string;
      };
  data?: D;
  timeout?: number;
  responseType?: "json" | "text" | "arraybuffer";
  responseEncoding?: string;
  validateStatus?: ((status: number) => boolean) | null;
  auth?: {
    username: string;
    password: string;
  };
  maxContentLength?: number;
  maxBodyLength?: number;
  maxRedirects?: number;
  decompress?: boolean;
  keepAlive?: boolean;
  maxIdleConnections?: number;
  keepAliveTimeout?: number;
  profile?: TransportProfile;
  port?: number;
  serverName?: string;
  caCert?: string;
  caDirectory?: string;
}

export interface AxiosResponse<T = unknown, D = unknown> {
  data: T;
  status: number;
  statusText: string;
  headers: Record<string, string | string[]>;
  config: AxiosRequestConfig<D>;
  request: {
    url: string;
    host: string;
    port: number;
  };
  protocol: string;
  cipherSuite: string;
  attemptedCipherSuites: string[];
  connectionReused: boolean;
  connectionId: number;
  connectionPool: ConnectionPoolInfo;
}

export class AxiosError<T = unknown, D = unknown> extends Error {
  readonly code?: string;
  readonly config?: AxiosRequestConfig<D>;
  readonly response?: AxiosResponse<T, D>;
  readonly isAxiosError: true;
  toJSON(): {
    message: string;
    name: string;
    code?: string;
    config?: AxiosRequestConfig<D>;
    status?: number;
  };
}

export interface AxiosInterceptorManager<T> {
  use(
    onFulfilled?: (value: T) => T | Promise<T>,
    onRejected?: (error: unknown) => unknown,
    options?: { runWhen?: (value: T) => boolean },
  ): number;
  eject(id: number): void;
  clear(): void;
}

export interface AxiosInstance {
  <T = unknown, D = unknown>(
    config: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  <T = unknown, D = unknown>(
    url: string,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  request<T = unknown, D = unknown>(
    config: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  request<T = unknown, D = unknown>(
    url: string,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  get<T = unknown, D = unknown>(
    url: string,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  delete<T = unknown, D = unknown>(
    url: string,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  head<T = unknown, D = unknown>(
    url: string,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  options<T = unknown, D = unknown>(
    url: string,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  post<T = unknown, D = unknown>(
    url: string,
    data?: D,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  put<T = unknown, D = unknown>(
    url: string,
    data?: D,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  patch<T = unknown, D = unknown>(
    url: string,
    data?: D,
    config?: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
  getUri(config?: AxiosRequestConfig): string;
  create(config?: AxiosRequestConfig): AxiosInstance;
  isAxiosError(error: unknown): error is AxiosError;
  all<T extends readonly unknown[]>(
    promises: T,
  ): Promise<{ -readonly [K in keyof T]: AxiosResolved<T[K]> }>;
  spread<T extends unknown[], R>(callback: (...values: T) => R): (values: T) => R;
  AxiosError: typeof AxiosError;
  defaults: AxiosRequestConfig;
  interceptors: {
    request: AxiosInterceptorManager<AxiosRequestConfig>;
    response: AxiosInterceptorManager<AxiosResponse>;
  };
}

export interface RequestDebuggerOptions {
  client?: AxiosInstance;
  logger?: (line: string) => void;
  checkTcp?: boolean;
}

export class RequestDebugger {
  constructor(options?: RequestDebuggerOptions);
  request<T = unknown, D = unknown>(
    config: AxiosRequestConfig<D>,
  ): Promise<AxiosResponse<T, D>>;
}

export const PROFILES: Readonly<
  Record<
    TransportProfile,
    {
      protocol: string;
      cipherSuite: string;
      cipherSuites: readonly string[];
    }
  >
>;
export function request(options: LegacyRequestOptions): Promise<NativeResponse>;
export function probe(options: ProbeOptions): Promise<ProbeResult>;
export function clearCaCache(): Promise<void>;
export function clearConnectionPool(): void;
export const axios: AxiosInstance;
export function create(config?: AxiosRequestConfig): AxiosInstance;
export function isAxiosError(error: unknown): error is AxiosError;
