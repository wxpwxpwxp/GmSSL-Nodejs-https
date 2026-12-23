#include <node_api.h>

#include <gmssl/tls.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef WIN32
#include <io.h>
#include <process.h>
#include <winsock2.h>
#define GMSSL_DUP _dup
#define GMSSL_DUP2 _dup2
#define GMSSL_FILENO _fileno
#define GMSSL_CLOSE _close
#define GMSSL_GETPID _getpid
#define GMSSL_UNLINK _unlink
#else
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define GMSSL_DUP dup
#define GMSSL_DUP2 dup2
#define GMSSL_FILENO fileno
#define GMSSL_CLOSE close
#define GMSSL_GETPID getpid
#define GMSSL_UNLINK unlink
#endif

namespace {

constexpr size_t kMaxRequestBytes = 16 * 1024 * 1024;
constexpr size_t kMaxResponseBytes = 16 * 1024 * 1024;
constexpr int kDefaultTimeoutMs = 10000;
constexpr int kMaxTimeoutMs = 120000;

struct ClientOptions {
  std::string host;
  std::string server_name;
  std::string ca_cert;
  std::vector<int> preferred_cipher_suites;
  int port = 443;
  int timeout_ms = kDefaultTimeoutMs;
};

struct RequestOptions : ClientOptions {
  std::string profile;
  std::vector<uint8_t> request;
  std::string request_method;
  bool keep_alive = false;
  int max_idle_connections = 8;
  int idle_timeout_ms = 30000;
};

struct ProbeOptions : ClientOptions {};

struct RequestWork {
  napi_deferred deferred = nullptr;
  napi_async_work work = nullptr;
  RequestOptions options;
  std::vector<uint8_t> response;
  std::string protocol;
  std::string cipher_suite;
  std::vector<std::string> attempted_cipher_suites;
  bool connection_reused = false;
  uint64_t connection_id = 0;
  bool pool_enabled = false;
  size_t pool_idle_connections = 0;
  size_t pool_active_connections = 0;
  size_t pool_total_connections = 0;
  size_t pool_idle_connections_for_key = 0;
  int pool_max_idle_connections = 0;
  int pool_idle_timeout_ms = 0;
  std::string error;
};

struct ProbeAttemptResult {
  std::string profile;
  std::string protocol;
  std::string cipher_suite;
  bool supported = false;
  std::string negotiated_protocol;
  std::string negotiated_cipher_suite;
  std::string error;
};

struct ProbeWork {
  napi_deferred deferred = nullptr;
  napi_async_work work = nullptr;
  ProbeOptions options;
  std::vector<ProbeAttemptResult> attempts;
  std::vector<std::string> protocols;
  std::vector<std::string> cipher_suites;
  std::string error;
};

enum class SocketInterest {
  kRead,
  kWrite,
};

std::once_flag socket_init_flag;
int socket_init_result = 0;
std::mutex stderr_capture_mutex;
std::atomic<unsigned long> stderr_capture_sequence{0};

bool IsIpv4Literal(const std::string& host) {
  size_t part_start = 0;
  int parts = 0;
  while (part_start <= host.size()) {
    const size_t dot = host.find('.', part_start);
    const size_t part_end = dot == std::string::npos ? host.size() : dot;
    if (part_end == part_start || part_end - part_start > 3) {
      return false;
    }
    int value = 0;
    for (size_t i = part_start; i < part_end; i++) {
      if (host[i] < '0' || host[i] > '9') {
        return false;
      }
      value = value * 10 + (host[i] - '0');
    }
    if (value > 255) {
      return false;
    }
    parts++;
    if (dot == std::string::npos) {
      break;
    }
    part_start = dot + 1;
  }
  return parts == 4;
}

std::string TempDirectory() {
#ifdef WIN32
  const char* value = std::getenv("TEMP");
  if (!value || !value[0]) {
    value = std::getenv("TMP");
  }
  return value && value[0] ? std::string(value) : std::string(".");
#else
  const char* value = std::getenv("TMPDIR");
  return value && value[0] ? std::string(value) : std::string("/tmp");
#endif
}

std::string TrimmedLine(const std::string& line) {
  size_t begin = 0;
  size_t end = line.size();
  while (begin < end && (line[begin] == ' ' || line[begin] == '\t' ||
                         line[begin] == '\r' || line[begin] == '\n')) {
    begin++;
  }
  while (end > begin && (line[end - 1] == ' ' || line[end - 1] == '\t' ||
                         line[end - 1] == '\r' || line[end - 1] == '\n')) {
    end--;
  }
  std::string result = line.substr(begin, end - begin);
  const size_t slash = result.find_last_of("/\\");
  if (slash != std::string::npos && slash + 1 < result.size() &&
      result.find(':', slash) != std::string::npos) {
    result = result.substr(slash + 1);
  }
  return result;
}

std::string FormatGmsslDiagnostics(const std::string& raw) {
  std::vector<std::string> lines;
  std::string::size_type start = 0;
  while (start <= raw.size()) {
    std::string::size_type end = raw.find('\n', start);
    if (end == std::string::npos) {
      end = raw.size();
    }
    const std::string line = TrimmedLine(raw.substr(start, end - start));
    if (!line.empty() && (lines.empty() || lines.back() != line)) {
      lines.push_back(line);
    }
    if (end == raw.size()) {
      break;
    }
    start = end + 1;
  }
  constexpr size_t kMaxDiagnosticLines = 12;
  if (lines.size() > kMaxDiagnosticLines) {
    lines.erase(lines.begin(), lines.end() - kMaxDiagnosticLines);
  }
  std::string result;
  for (size_t i = 0; i < lines.size(); i++) {
    if (i > 0) {
      result += " -> ";
    }
    result += lines[i];
  }
  return result;
}

class StderrCapture {
 public:
  StderrCapture() = default;
  ~StderrCapture() {
    Stop();
  }

  bool Start() {
    if (active_) {
      return true;
    }
    stderr_capture_mutex.lock();
    lock_held_ = true;

    const std::string path =
        TempDirectory() + "/gmssl-diag-" +
        std::to_string(static_cast<long long>(GMSSL_GETPID())) + "-" +
        std::to_string(stderr_capture_sequence.fetch_add(1)) + ".log";
    temp_file_ = std::fopen(path.c_str(), "w+b");
    if (!temp_file_) {
      ReleaseLock();
      return false;
    }
    temp_path_ = path;
    std::fflush(stderr);
    saved_fd_ = GMSSL_DUP(GMSSL_FILENO(stderr));
    if (saved_fd_ < 0 ||
        GMSSL_DUP2(GMSSL_FILENO(temp_file_), GMSSL_FILENO(stderr)) != 0) {
      if (saved_fd_ >= 0) {
        GMSSL_CLOSE(saved_fd_);
        saved_fd_ = -1;
      }
      std::fclose(temp_file_);
      temp_file_ = nullptr;
      GMSSL_UNLINK(temp_path_.c_str());
      temp_path_.clear();
      ReleaseLock();
      return false;
    }
    active_ = true;
    return true;
  }

  std::string Stop() {
    if (!active_) {
      ReleaseLock();
      return {};
    }
    std::fflush(stderr);
    GMSSL_DUP2(saved_fd_, GMSSL_FILENO(stderr));
    GMSSL_CLOSE(saved_fd_);
    saved_fd_ = -1;
    active_ = false;

    std::string raw;
    if (temp_file_) {
      std::fflush(temp_file_);
      std::fseek(temp_file_, 0, SEEK_END);
      const long size = std::ftell(temp_file_);
      if (size > 0) {
        constexpr long kMaxBytes = 65536;
        long offset = size > kMaxBytes ? size - kMaxBytes : 0;
        std::fseek(temp_file_, offset, SEEK_SET);
        std::string buffer(static_cast<size_t>(size - offset), '\0');
        const size_t read =
            std::fread(&buffer[0], 1, buffer.size(), temp_file_);
        buffer.resize(read);
        raw = std::move(buffer);
      }
      std::fclose(temp_file_);
      temp_file_ = nullptr;
    }
    if (!temp_path_.empty()) {
      GMSSL_UNLINK(temp_path_.c_str());
      temp_path_.clear();
    }
    ReleaseLock();
    return FormatGmsslDiagnostics(raw);
  }

 private:
  void ReleaseLock() {
    if (lock_held_) {
      lock_held_ = false;
      stderr_capture_mutex.unlock();
    }
  }

  FILE* temp_file_ = nullptr;
  int saved_fd_ = -1;
  bool active_ = false;
  bool lock_held_ = false;
  std::string temp_path_;
};

napi_value ThrowTypeError(napi_env env, const char* message) {
  napi_throw_type_error(env, nullptr, message);
  return nullptr;
}

napi_value ThrowError(napi_env env, const char* message) {
  napi_throw_error(env, nullptr, message);
  return nullptr;
}

bool GetProperty(napi_env env, napi_value object, const char* name, napi_value* value) {
  return napi_get_named_property(env, object, name, value) == napi_ok;
}

bool ReadString(napi_env env, napi_value value, std::string* output) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_string) {
    return false;
  }

  size_t length = 0;
  if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok) {
    return false;
  }
  std::string result(length + 1, '\0');
  size_t written = 0;
  if (napi_get_value_string_utf8(env, value, &result[0], result.size(), &written) != napi_ok) {
    return false;
  }
  result.resize(written);
  if (result.find('\0') != std::string::npos) {
    return false;
  }
  *output = std::move(result);
  return true;
}

bool ReadOptionalInteger(
    napi_env env,
    napi_value object,
    const char* name,
    int default_value,
    int min_value,
    int max_value,
    int* output) {
  napi_value value;
  if (!GetProperty(env, object, name, &value)) {
    return false;
  }

  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok) {
    return false;
  }
  if (type == napi_undefined) {
    *output = default_value;
    return true;
  }
  if (type != napi_number) {
    return false;
  }

  double number = 0;
  if (napi_get_value_double(env, value, &number) != napi_ok ||
      !std::isfinite(number) || std::floor(number) != number ||
      number < min_value || number > max_value) {
    return false;
  }
  *output = static_cast<int>(number);
  return true;
}

bool ReadOptionalBoolean(
    napi_env env,
    napi_value object,
    const char* name,
    bool default_value,
    bool* output) {
  napi_value value;
  if (!GetProperty(env, object, name, &value)) {
    return false;
  }

  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok) {
    return false;
  }
  if (type == napi_undefined) {
    *output = default_value;
    return true;
  }
  if (type != napi_boolean) {
    return false;
  }
  bool result = false;
  if (napi_get_value_bool(env, value, &result) != napi_ok) {
    return false;
  }
  *output = result;
  return true;
}

bool ReadRequestData(napi_env env, napi_value value, std::vector<uint8_t>* output) {
  bool is_buffer = false;
  if (napi_is_buffer(env, value, &is_buffer) != napi_ok) {
    return false;
  }

  if (is_buffer) {
    void* data = nullptr;
    size_t length = 0;
    if (napi_get_buffer_info(env, value, &data, &length) != napi_ok ||
        length == 0 || length > kMaxRequestBytes) {
      return false;
    }
    const auto* bytes = static_cast<const uint8_t*>(data);
    output->assign(bytes, bytes + length);
    return true;
  }

  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_string) {
    return false;
  }
  size_t length = 0;
  if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok ||
      length == 0 || length > kMaxRequestBytes) {
    return false;
  }
  output->resize(length + 1);
  size_t written = 0;
  if (napi_get_value_string_utf8(
          env, value, reinterpret_cast<char*>(output->data()), length + 1, &written) != napi_ok ||
      written != length) {
    return false;
  }
  output->resize(length);
  return true;
}

int NationalCipherSuiteFromName(const std::string& name) {
  if (name == "TLS_ECC_SM4_GCM_SM3") {
    return TLS_cipher_ecc_sm4_gcm_sm3;
  }
  if (name == "TLS_ECC_SM4_CBC_SM3") {
    return TLS_cipher_ecc_sm4_cbc_sm3;
  }
  if (name == "TLS_ECDHE_SM4_GCM_SM3") {
    return TLS_cipher_ecdhe_sm4_gcm_sm3;
  }
  if (name == "TLS_ECDHE_SM4_CBC_SM3") {
    return TLS_cipher_ecdhe_sm4_cbc_sm3;
  }
  if (name == "TLS_SM4_GCM_SM3") {
    return TLS_cipher_sm4_gcm_sm3;
  }
  if (name == "TLS_SM4_CCM_SM3") {
    return TLS_cipher_sm4_ccm_sm3;
  }
  return 0;
}

bool ParseClientOptions(
    napi_env env,
    napi_value value,
    ClientOptions* options,
    std::string* error) {
  napi_value property;
  if (!GetProperty(env, value, "host", &property) ||
      !ReadString(env, property, &options->host) || options->host.empty() ||
      options->host.size() > 253) {
    *error = "options.host must be a non-empty hostname or IPv4 address.";
    return false;
  }

  if (!GetProperty(env, value, "caCert", &property) ||
      !ReadString(env, property, &options->ca_cert) || options->ca_cert.empty()) {
    *error = "options.caCert must be a readable PEM trust certificate path.";
    return false;
  }

  if (!ReadOptionalInteger(env, value, "port", 443, 1, 65535, &options->port)) {
    *error = "options.port must be an integer between 1 and 65535.";
    return false;
  }
  if (!ReadOptionalInteger(
          env, value, "timeoutMs", kDefaultTimeoutMs, 1, kMaxTimeoutMs, &options->timeout_ms)) {
    *error = "options.timeoutMs must be an integer between 1 and 120000.";
    return false;
  }

  if (!GetProperty(env, value, "serverName", &property)) {
    *error = "Unable to read options.serverName.";
    return false;
  }
  napi_valuetype server_name_type;
  if (napi_typeof(env, property, &server_name_type) != napi_ok) {
    *error = "options.serverName must be a string when provided.";
    return false;
  }
  if (server_name_type == napi_undefined) {
    options->server_name = options->host;
  } else if (!ReadString(env, property, &options->server_name) ||
             options->server_name.empty() || options->server_name.size() > 253) {
    *error = "options.serverName must be a non-empty string when provided.";
    return false;
  }

  auto add_cipher_suite_name = [&](napi_value item) -> bool {
    std::string name;
    if (!ReadString(env, item, &name) || name.empty()) {
      *error = "options.cipherSuites must contain non-empty cipher suite names.";
      return false;
    }
    const int suite = NationalCipherSuiteFromName(name);
    if (suite == 0) {
      *error = "options.cipherSuites contains an unsupported cipher suite: " + name;
      return false;
    }
    if (std::find(
            options->preferred_cipher_suites.begin(),
            options->preferred_cipher_suites.end(),
            suite) == options->preferred_cipher_suites.end()) {
      options->preferred_cipher_suites.push_back(suite);
    }
    return true;
  };

  napi_value cipher_suite_property;
  if (!GetProperty(env, value, "cipherSuite", &cipher_suite_property)) {
    *error = "Unable to read options.cipherSuite.";
    return false;
  }
  napi_valuetype cipher_suite_type;
  if (napi_typeof(env, cipher_suite_property, &cipher_suite_type) != napi_ok) {
    *error = "options.cipherSuite must be a string when provided.";
    return false;
  }
  if (cipher_suite_type != napi_undefined) {
    if (!add_cipher_suite_name(cipher_suite_property)) {
      return false;
    }
  }

  napi_value cipher_suites_property;
  if (!GetProperty(env, value, "cipherSuites", &cipher_suites_property)) {
    *error = "Unable to read options.cipherSuites.";
    return false;
  }
  napi_valuetype cipher_suites_type;
  if (napi_typeof(env, cipher_suites_property, &cipher_suites_type) != napi_ok) {
    *error = "options.cipherSuites must be a string or an array of strings when provided.";
    return false;
  }
  if (cipher_suites_type != napi_undefined) {
    if (cipher_suites_type == napi_string) {
      if (!add_cipher_suite_name(cipher_suites_property)) {
        return false;
      }
    } else {
      bool is_array = false;
      if (napi_is_array(env, cipher_suites_property, &is_array) != napi_ok ||
          !is_array) {
        *error = "options.cipherSuites must be a string or an array of strings when provided.";
        return false;
      }
      uint32_t length = 0;
      if (napi_get_array_length(env, cipher_suites_property, &length) != napi_ok) {
        *error = "Unable to read options.cipherSuites.";
        return false;
      }
      for (uint32_t i = 0; i < length; i++) {
        napi_value item;
        if (napi_get_element(env, cipher_suites_property, i, &item) != napi_ok ||
            !add_cipher_suite_name(item)) {
          return false;
        }
      }
    }
  }

  return true;
}

std::string LowerAscii(std::string value) {
  for (char& character : value) {
    character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
  }
  return value;
}

std::string TrimOws(const std::string& value) {
  size_t begin = 0;
  size_t end = value.size();
  while (begin < end && (value[begin] == ' ' || value[begin] == '\t')) {
    begin++;
  }
  while (end > begin && (value[end - 1] == ' ' || value[end - 1] == '\t')) {
    end--;
  }
  return value.substr(begin, end - begin);
}

bool IsHttpTokenChar(char character) {
  const unsigned char byte = static_cast<unsigned char>(character);
  if (byte <= 0x20 || byte >= 0x7f) {
    return false;
  }
  switch (character) {
    case '(': case ')': case '<': case '>': case '@': case ',': case ';':
    case ':': case '\\': case '"': case '/': case '[': case ']': case '?':
    case '=': case '{': case '}':
      return false;
    default:
      return true;
  }
}

bool ParseHeaderBlock(
    const std::string& block,
    size_t first_line_end,
    std::map<std::string, std::string>* headers,
    std::string* error) {
  headers->clear();
  std::string last_name;
  size_t position = first_line_end + 2;
  while (position < block.size()) {
    size_t line_end = block.find("\r\n", position);
    if (line_end == std::string::npos) {
      line_end = block.size();
    }
    const std::string line = block.substr(position, line_end - position);
    position = line_end + 2;
    if (line.empty()) {
      continue;
    }
    if (line[0] == ' ' || line[0] == '\t') {
      if (last_name.empty()) {
        *error = "Malformed HTTP header continuation line.";
        return false;
      }
      (*headers)[last_name] += " " + TrimOws(line);
      continue;
    }
    const size_t separator = line.find(':');
    if (separator == std::string::npos || separator == 0) {
      *error = "Malformed HTTP header line.";
      return false;
    }
    std::string name = line.substr(0, separator);
    for (size_t i = 0; i < name.size(); i++) {
      if (!IsHttpTokenChar(name[i])) {
        *error = "Malformed HTTP header name.";
        return false;
      }
    }
    name = LowerAscii(name);
    const std::string value = TrimOws(line.substr(separator + 1));
    auto existing = headers->find(name);
    if (existing == headers->end()) {
      (*headers)[name] = value;
    } else {
      existing->second += ", " + value;
    }
    last_name = name;
  }
  return true;
}

bool HeaderHasToken(const std::string& value, const std::string& token) {
  size_t start = 0;
  while (start <= value.size()) {
    const size_t comma = value.find(',', start);
    const std::string item = LowerAscii(
        TrimOws(value.substr(start, comma == std::string::npos ? value.size() - start
                                                               : comma - start)));
    if (item == token) {
      return true;
    }
    if (comma == std::string::npos) {
      break;
    }
    start = comma + 1;
  }
  return false;
}

bool ParseHttpRequestMethod(const std::vector<uint8_t>& request, std::string* method) {
  if (request.empty()) {
    return false;
  }
  size_t length = 0;
  while (length < request.size() &&
         request[length] != ' ' && request[length] != '\r' && request[length] != '\n') {
    if (!IsHttpTokenChar(static_cast<char>(request[length]))) {
      return false;
    }
    length++;
  }
  if (length == 0 || length >= request.size() || request[length] != ' ') {
    return false;
  }
  std::string value(reinterpret_cast<const char*>(request.data()), length);
  for (char& character : value) {
    if (character >= 'a' && character <= 'z') {
      character = static_cast<char>(character - 'a' + 'A');
    }
  }
  *method = std::move(value);
  return true;
}

bool HttpRequestAsksClose(const std::vector<uint8_t>& request) {
  const std::string text(reinterpret_cast<const char*>(request.data()), request.size());
  const size_t header_end = text.find("\r\n\r\n");
  if (header_end == std::string::npos) {
    return false;
  }
  const size_t first_line_end = text.find("\r\n");
  if (first_line_end == std::string::npos || first_line_end > header_end) {
    return false;
  }
  std::map<std::string, std::string> headers;
  std::string error;
  if (!ParseHeaderBlock(
          text.substr(0, header_end), first_line_end, &headers, &error)) {
    return false;
  }
  const auto connection = headers.find("connection");
  if (connection == headers.end()) {
    return false;
  }
  return HeaderHasToken(connection->second, "close");
}

bool ParseOptions(napi_env env, napi_value value, RequestOptions* options, std::string* error) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_object) {
    *error = "request(options) requires an options object.";
    return false;
  }

  napi_value property;
  if (!GetProperty(env, value, "profile", &property) ||
      !ReadString(env, property, &options->profile)) {
    *error = "options.profile must be tlcp, tls12, or tls13.";
    return false;
  }
  if (options->profile != "tlcp" && options->profile != "tls12" &&
      options->profile != "tls13") {
    *error = "options.profile must be tlcp, tls12, or tls13.";
    return false;
  }

  if (!ParseClientOptions(env, value, options, error)) {
    return false;
  }

  if (!GetProperty(env, value, "data", &property) ||
      !ReadRequestData(env, property, &options->request)) {
    *error = "options.data must be a non-empty string or Buffer no larger than 16 MiB.";
    return false;
  }

  if (!ReadOptionalBoolean(env, value, "keepAlive", false, &options->keep_alive)) {
    *error = "options.keepAlive must be a boolean when provided.";
    return false;
  }
  if (!ReadOptionalInteger(
          env, value, "maxIdleConnections", 8, 0, 256, &options->max_idle_connections)) {
    *error = "options.maxIdleConnections must be an integer between 0 and 256.";
    return false;
  }
  if (!ReadOptionalInteger(
          env, value, "idleTimeoutMs", 30000, 1, 600000, &options->idle_timeout_ms)) {
    *error = "options.idleTimeoutMs must be an integer between 1 and 600000.";
    return false;
  }
  if (options->keep_alive &&
      !ParseHttpRequestMethod(options->request, &options->request_method)) {
    *error = "options.keepAlive requires options.data to start with an HTTP/1.x request line.";
    return false;
  }

  return true;
}

bool ParseProbeOptions(napi_env env, napi_value value, ProbeOptions* options, std::string* error) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_object) {
    *error = "probe(options) requires an options object.";
    return false;
  }
  return ParseClientOptions(env, value, options, error);
}

bool WaitForSocket(
    tls_socket_t socket,
    SocketInterest interest,
    const std::chrono::steady_clock::time_point& deadline,
    std::string* error) {
  for (;;) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      *error = "TLS operation timed out.";
      return false;
    }

    const auto remaining =
        std::chrono::duration_cast<std::chrono::microseconds>(deadline - now);
    timeval timeout{};
    timeout.tv_sec = static_cast<long>(remaining.count() / 1000000);
    timeout.tv_usec = static_cast<long>(remaining.count() % 1000000);

    fd_set read_set;
    fd_set write_set;
    FD_ZERO(&read_set);
    FD_ZERO(&write_set);
    if (interest == SocketInterest::kRead) {
      FD_SET(socket, &read_set);
    } else {
      FD_SET(socket, &write_set);
    }

#ifdef WIN32
    const int result = select(0, &read_set, &write_set, nullptr, &timeout);
#else
    const int result = select(socket + 1, &read_set, &write_set, nullptr, &timeout);
#endif
    if (result > 0) {
      return true;
    }
    if (result == 0) {
      *error = "TLS operation timed out.";
      return false;
    }
    if (tls_socket_get_error_type(tls_socket_get_error(), 0) ==
        TLS_SOCKET_ERR_INTERRUPTED) {
      continue;
    }
    *error = "Socket readiness wait failed.";
    return false;
  }
}

bool ConnectSocket(
    tls_socket_t socket,
    const sockaddr_in& address,
    const std::chrono::steady_clock::time_point& deadline,
    std::string* error) {
  if (tls_socket_set_nonblocking(socket, 1) != 1) {
    *error = "Failed to make the socket non-blocking.";
    return false;
  }
  if (tls_socket_connect(socket, &address) == 1) {
    return true;
  }

  const tls_socket_err_t socket_error =
      tls_socket_get_error_type(tls_socket_get_error(), 0);
  if (socket_error != TLS_SOCKET_ERR_WANT_WRITE &&
      socket_error != TLS_SOCKET_ERR_WANT_READ) {
    *error = "TCP connection failed.";
    return false;
  }
  if (!WaitForSocket(socket, SocketInterest::kWrite, deadline, error)) {
    return false;
  }

  int connect_error = 0;
  tls_socklen_t error_length = static_cast<tls_socklen_t>(sizeof(connect_error));
#ifdef WIN32
  const int result = getsockopt(
      socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&connect_error), &error_length);
#else
  const int result = getsockopt(socket, SOL_SOCKET, SO_ERROR, &connect_error, &error_length);
#endif
  if (result != 0 || connect_error != 0) {
    *error = "TCP connection failed after socket readiness.";
    return false;
  }
  return true;
}

const char* TlsHandshakeStateName(int state) {
  switch (state) {
    case TLS_state_handshake_init: return "handshake_init";
    case TLS_state_client_hello: return "client_hello";
    case TLS_state_early_data: return "early_data";
    case TLS_state_end_of_early_data: return "end_of_early_data";
    case TLS_state_hello_retry_request: return "hello_retry_request";
    case TLS_state_client_hello_again: return "client_hello_again";
    case TLS_state_server_hello: return "server_hello";
    case TLS_state_encrypted_extensions: return "encrypted_extensions";
    case TLS_state_server_certificate: return "server_certificate";
    case TLS_state_server_key_exchange: return "server_key_exchange";
    case TLS_state_certificate_request: return "certificate_request";
    case TLS_state_server_hello_done: return "server_hello_done";
    case TLS_state_client_certificate: return "client_certificate";
    case TLS_state_client_key_exchange: return "client_key_exchange";
    case TLS_state_certificate_verify: return "certificate_verify";
    case TLS_state_client_certificate_verify: return "client_certificate_verify";
    case TLS_state_generate_keys: return "generate_keys";
    case TLS_state_client_change_cipher_spec: return "client_change_cipher_spec";
    case TLS_state_client_finished: return "client_finished";
    case TLS_state_server_change_cipher_spec: return "server_change_cipher_spec";
    case TLS_state_server_finished: return "server_finished";
    case TLS_state_new_session_ticket: return "new_session_ticket";
    case TLS_state_handshake_over: return "handshake_over";
    case TLS_state_send_record: return "send_record";
    case TLS_state_recv_record_header: return "recv_record_header";
    case TLS_state_recv_record_data: return "recv_record_data";
    default: return "unknown";
  }
}

std::string TlsErrorName(int result) {
  switch (result) {
    case TLS_ERROR_RECV_AGAIN: return "WANT_READ";
    case TLS_ERROR_SEND_AGAIN: return "WANT_WRITE";
    case TLS_ERROR_TCP_CLOSED: return "TCP_CLOSED";
    case TLS_ERROR_SYSCALL: return "SYSCALL_ERROR";
    default: return "GENERIC_ERROR";
  }
}

void AppendServerAlert(const TLS_CONNECT* connection, std::string* error) {
  if (!connection || connection->recordlen < 5) {
    return;
  }
  const int record_type = tls_record_type(connection->record);
  if (record_type == TLS_record_alert && connection->recordlen >= 7) {
    int level = 0;
    int description = 0;
    if (tls_record_get_alert(connection->record, &level, &description) == 1) {
      const char* level_name = tls_alert_level_name(level);
      const char* description_text = tls_alert_description_text(description);
      *error += ", server_alert=";
      *error += level_name ? level_name : "unknown";
      *error += "/";
      *error += description_text ? description_text : "unknown";
      *error += "(" + std::to_string(description) + ")";
    }
    return;
  }
  if (record_type == TLS_record_handshake && connection->recordlen >= 6) {
    const char* type_name = tls_handshake_type_name(connection->record[5]);
    *error += ", server_handshake=";
    *error += type_name ? type_name : std::to_string(connection->record[5]);
    static const char kHex[] = "0123456789abcdef";
    *error += ", server_record=\"";
    const size_t hex_len =
        std::min<size_t>(connection->recordlen, 16);
    for (size_t i = 0; i < hex_len; i++) {
      const uint8_t byte = connection->record[i];
      *error += kHex[byte >> 4];
      *error += kHex[byte & 0x0f];
    }
    *error += "\"";
  }
}

bool DoHandshake(
    TLS_CONNECT* connection,
    const std::chrono::steady_clock::time_point& deadline,
    std::string* error) {
  for (;;) {
    const int result = tls_do_handshake(connection);
    if (result == 1) {
      return true;
    }
    if (result == TLS_ERROR_RECV_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kRead, deadline, error)) {
        continue;
      }
      *error += " (state=" + std::string(TlsHandshakeStateName(connection->handshake_state)) + ")";
      AppendServerAlert(connection, error);
      return false;
    }
    if (result == TLS_ERROR_SEND_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kWrite, deadline, error)) {
        continue;
      }
      *error += " (state=" + std::string(TlsHandshakeStateName(connection->handshake_state)) + ")";
      AppendServerAlert(connection, error);
      return false;
    }
    *error = "GmSSL TLS handshake failed (error " + std::to_string(result) +
             " " + TlsErrorName(result) + ", state=" +
             TlsHandshakeStateName(connection->handshake_state) + ")";
    AppendServerAlert(connection, error);
    if (connection->verify_result != 0) {
      *error += ", verify_result=" + std::to_string(connection->verify_result);
    }
    *error += ".";
    return false;
  }
}

bool SendRequest(
    TLS_CONNECT* connection,
    const std::vector<uint8_t>& request,
    const std::chrono::steady_clock::time_point& deadline,
    std::string* error) {
  size_t offset = 0;
  while (offset < request.size()) {
    size_t sent = 0;
    const int result =
        tls_send(connection, request.data() + offset, request.size() - offset, &sent);
    if (result == 1) {
      if (sent == 0) {
        *error = "GmSSL TLS send made no progress.";
        return false;
      }
      offset += sent;
      continue;
    }
    if (result == TLS_ERROR_RECV_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kRead, deadline, error)) {
        continue;
      }
      return false;
    }
    if (result == TLS_ERROR_SEND_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kWrite, deadline, error)) {
        continue;
      }
      return false;
    }
    *error = "GmSSL TLS send failed (error " + std::to_string(result) + ").";
    return false;
  }
  return true;
}

bool ReceiveResponse(
    TLS_CONNECT* connection,
    std::vector<uint8_t>* response,
    const std::chrono::steady_clock::time_point& deadline,
    std::string* error) {
  uint8_t buffer[8192];
  for (;;) {
    size_t received = 0;
    const int result = tls_recv(connection, buffer, sizeof(buffer), &received);
    if (result == 1) {
      if (received == 0) {
        continue;
      }
      if (received > kMaxResponseBytes - response->size()) {
        *error = "TLS response exceeds the 16 MiB size limit.";
        return false;
      }
      response->insert(response->end(), buffer, buffer + received);
      continue;
    }
    if (result == 0) {
      return true;
    }
    if (result == TLS_ERROR_RECV_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kRead, deadline, error)) {
        continue;
      }
      return false;
    }
    if (result == TLS_ERROR_SEND_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kWrite, deadline, error)) {
        continue;
      }
      return false;
    }
    if (result == TLS_ERROR_TCP_CLOSED) {
      if (!response->empty()) {
        return true;
      }
      *error = "TLS peer closed the connection without close_notify.";
      return false;
    }
    *error = "GmSSL TLS receive failed (error " + std::to_string(result) + ").";
    return false;
  }
}

int GetProtocol(const std::string& profile) {
  if (profile == "tlcp") {
    return TLS_protocol_tlcp;
  }
  if (profile == "tls12") {
    return TLS_protocol_tls12;
  }
  return TLS_protocol_tls13;
}

std::vector<int> GetCipherSuites(
    const std::string& profile,
    const std::vector<int>& preferred) {
  std::vector<int> candidates;
  if (profile == "tlcp") {
    candidates = {
        TLS_cipher_ecc_sm4_gcm_sm3,
        TLS_cipher_ecc_sm4_cbc_sm3,
        TLS_cipher_ecdhe_sm4_gcm_sm3,
        TLS_cipher_ecdhe_sm4_cbc_sm3,
    };
  } else if (profile == "tls12") {
    candidates = {
        TLS_cipher_ecc_sm4_gcm_sm3,
        TLS_cipher_ecc_sm4_cbc_sm3,
        TLS_cipher_ecdhe_sm4_gcm_sm3,
        TLS_cipher_ecdhe_sm4_cbc_sm3,
    };
  } else {
    candidates = {
        TLS_cipher_ecc_sm4_gcm_sm3,
        TLS_cipher_ecc_sm4_cbc_sm3,
        TLS_cipher_sm4_gcm_sm3,
        TLS_cipher_sm4_ccm_sm3,
    };
  }

  std::vector<int> supported;
  for (const int candidate : candidates) {
    for (size_t i = 0; i < tls_cipher_suites_cnt; i++) {
      if (tls_cipher_suites[i] == candidate) {
        supported.push_back(candidate);
        break;
      }
    }
  }

  std::vector<int> ordered;
  auto add_unique = [&](int suite) {
    if (std::find(ordered.begin(), ordered.end(), suite) == ordered.end()) {
      ordered.push_back(suite);
    }
  };
  auto locally_available = [&](int suite) {
    return std::find(
               tls_cipher_suites,
               tls_cipher_suites + tls_cipher_suites_cnt,
               suite) != tls_cipher_suites + tls_cipher_suites_cnt;
  };
  for (const int suite : preferred) {
    if (locally_available(suite)) {
      add_unique(suite);
    }
  }
  for (const int suite : supported) {
    add_unique(suite);
  }
  return ordered;
}

bool InitializeSocketLibrary(std::string* error) {
  std::call_once(socket_init_flag, []() {
    socket_init_result = tls_socket_lib_init();
  });
  if (socket_init_result != 1) {
    *error = "GmSSL socket initialization failed.";
    return false;
  }
  return true;
}

const char* ProfileProtocolName(const std::string& profile) {
  if (profile == "tlcp") {
    return "TLCP 1.1";
  }
  if (profile == "tls12") {
    return "TLS 1.2";
  }
  return "TLS 1.3";
}

bool RunHandshakeAttempt(
    const ClientOptions& options,
    const std::string& profile,
    int cipher_suite,
    const std::chrono::steady_clock::time_point& deadline,
    TLS_CTX* context,
    TLS_CONNECT* connection,
    bool* context_initialized,
    bool* connection_initialized,
    tls_socket_t* socket,
    std::string* error,
    bool* retry_with_next_suite) {
  *retry_with_next_suite = false;

  if (tls_ctx_init(context, GetProtocol(profile), TLS_client_mode) != 1) {
    *error = "GmSSL TLS context initialization failed.";
    return false;
  }
  *context_initialized = true;
  context->supported_versions[0] = GetProtocol(profile);
  context->supported_versions_cnt = 1;
  if (profile == "tls13") {
    context->supported_versions[1] = TLS_protocol_tls12;
    context->supported_versions_cnt = 2;
  }

  if (tls_ctx_set_cipher_suites(context, &cipher_suite, 1) != 1) {
    *error = "GmSSL rejected cipher suite " +
             std::string(tls_cipher_suite_name(cipher_suite)) + ".";
    *retry_with_next_suite = true;
    return false;
  }
  if (tls_ctx_set_ca_certificates(
          context, options.ca_cert.c_str(), TLS_DEFAULT_VERIFY_DEPTH) != 1) {
    *error = "GmSSL could not load or initialize the CA certificate file.";
    return false;
  }
  if (profile != "tlcp") {
    const int group = tls_named_curve_from_name("sm2p256v1");
    const int signature = tls_signature_scheme_from_name("sm2sig_sm3");
    if (group == 0 || signature == 0 ||
        tls_ctx_set_supported_groups(context, &group, 1) != 1 ||
        tls_ctx_set_signature_algorithms(context, &signature, 1) != 1) {
      *error = "GmSSL could not configure SM2 key exchange and signature algorithms.";
      return false;
    }
    char* alpn_protocols[] = {
        const_cast<char*>("http/1.1"),
    };
    if (tls_ctx_set_application_layer_protocol_negotiation(
            context, alpn_protocols, 1) != 1) {
      *error = "GmSSL could not configure application-layer protocols.";
      return false;
    }
  }

  if (tls_init(connection, context) != 1) {
    *error = "GmSSL TLS connection initialization failed.";
    *retry_with_next_suite = true;
    return false;
  }
  *connection_initialized = true;
  if (profile == "tls13" &&
      tls_enable_signature_algorithms_cert(connection, 1) != 1) {
    *error = "GmSSL could not configure certificate signature algorithms.";
    return false;
  }
  if (tls_set_hostname(connection, options.server_name.c_str()) != 1 ||
      (!IsIpv4Literal(options.server_name) &&
       tls_set_server_name(connection) != 1)) {
    *error = "GmSSL could not configure certificate hostname verification and SNI.";
    return false;
  }

  struct sockaddr_in address {};
  if (tls_socket_get_addr(options.host.c_str(), options.port, &address) != 1) {
    *error = "GmSSL could not resolve the host to an IPv4 address.";
    return false;
  }
  if (tls_socket_create(socket, AF_INET, SOCK_STREAM, 0) != 1) {
    *error = "GmSSL could not create a TCP socket.";
    return false;
  }
  if (!ConnectSocket(*socket, address, deadline, error)) {
    return false;
  }
  if (tls_set_socket(connection, *socket) != 1) {
    *error = "GmSSL could not attach the TCP socket to the TLS connection.";
    return false;
  }
  if (!DoHandshake(connection, deadline, error)) {
    *retry_with_next_suite = true;
    return false;
  }
  return true;
}

bool RunRequest(
    RequestWork* work,
    TLS_CTX* context,
    TLS_CONNECT* connection,
    bool* context_initialized,
    bool* connection_initialized,
    tls_socket_t* socket,
    int cipher_suite,
    const std::chrono::steady_clock::time_point& deadline,
    bool* retry_with_next_suite) {
  if (!InitializeSocketLibrary(&work->error)) {
    return false;
  }
  if (!RunHandshakeAttempt(
          work->options,
          work->options.profile,
          cipher_suite,
          deadline,
          context,
          connection,
          context_initialized,
          connection_initialized,
          socket,
          &work->error,
          retry_with_next_suite)) {
    return false;
  }
  if (!SendRequest(connection, work->options.request, deadline, &work->error)) {
    return false;
  }
  if (!ReceiveResponse(connection, &work->response, deadline, &work->error)) {
    return false;
  }

  const char* protocol = tls_protocol_name(connection->protocol);
  const char* suite = tls_cipher_suite_name(connection->cipher_suite);
  work->protocol = protocol ? protocol : work->options.profile;
  work->cipher_suite = suite ? suite : "unknown";
  return true;
}

struct PooledConnection {
  uint64_t id = 0;
  TLS_CTX* context = nullptr;
  TLS_CONNECT* connection = nullptr;
  bool context_initialized = false;
  bool connection_initialized = false;
  tls_socket_t socket = tls_socket_invalid();
  std::string key;
  std::string protocol;
  std::string cipher_suite;
  std::vector<std::string> attempted_cipher_suites;
  std::chrono::steady_clock::time_point expires_at;

  PooledConnection() = default;
  PooledConnection(const PooledConnection&) = delete;
  PooledConnection& operator=(const PooledConnection&) = delete;

  ~PooledConnection() {
    Close();
  }

  void Close() {
    if (connection_initialized && connection) {
      tls_cleanup(connection);
      connection_initialized = false;
    }
    if (context_initialized && context) {
      tls_ctx_cleanup(context);
      context_initialized = false;
    }
    if (tls_socket_is_valid(socket)) {
      tls_socket_close(socket);
      socket = tls_socket_invalid();
    }
    delete connection;
    connection = nullptr;
    delete context;
    context = nullptr;
  }
};

struct ConnectionPool {
  std::mutex mutex;
  std::unordered_map<std::string, std::vector<std::unique_ptr<PooledConnection>>> idle;
  size_t total_idle = 0;
  size_t active = 0;
};

constexpr size_t kMaxTotalIdleConnections = 256;

ConnectionPool& GetConnectionPool() {
  static ConnectionPool* pool = new ConnectionPool();
  return *pool;
}

std::atomic<uint64_t> connection_id_sequence{1};

uint64_t NextConnectionId() {
  return connection_id_sequence.fetch_add(1, std::memory_order_relaxed);
}

void AppendPoolKeyField(std::string* key, const std::string& value) {
  key->append(std::to_string(value.size()));
  key->push_back(':');
  key->append(value);
  key->push_back(';');
}

std::string BuildPoolKey(const RequestOptions& options) {
  std::string key;
  AppendPoolKeyField(&key, options.profile);
  AppendPoolKeyField(&key, options.host);
  AppendPoolKeyField(&key, std::to_string(options.port));
  AppendPoolKeyField(&key, options.server_name);
  AppendPoolKeyField(&key, options.ca_cert);
  for (const int suite : options.preferred_cipher_suites) {
    AppendPoolKeyField(&key, std::to_string(suite));
  }
  return key;
}

std::unique_ptr<PooledConnection> AcquirePooledConnection(const std::string& key) {
  ConnectionPool& pool = GetConnectionPool();
  std::lock_guard<std::mutex> lock(pool.mutex);
  auto entry = pool.idle.find(key);
  if (entry == pool.idle.end()) {
    return nullptr;
  }
  std::vector<std::unique_ptr<PooledConnection>>& connections = entry->second;
  const auto now = std::chrono::steady_clock::now();
  for (auto iterator = connections.begin(); iterator != connections.end();) {
    if ((*iterator)->expires_at <= now) {
      iterator = connections.erase(iterator);
      pool.total_idle -= 1;
    } else {
      ++iterator;
    }
  }
  if (connections.empty()) {
    pool.idle.erase(entry);
    return nullptr;
  }
  std::unique_ptr<PooledConnection> connection = std::move(connections.back());
  connections.pop_back();
  pool.total_idle -= 1;
  pool.active += 1;
  if (connections.empty()) {
    pool.idle.erase(entry);
  }
  return connection;
}

void ActivatePooledConnection() {
  ConnectionPool& pool = GetConnectionPool();
  std::lock_guard<std::mutex> lock(pool.mutex);
  pool.active += 1;
}

void ReleasePooledConnection(
    std::unique_ptr<PooledConnection> connection,
    int max_idle_connections,
    int idle_timeout_ms) {
  if (!connection) {
    return;
  }
  ConnectionPool& pool = GetConnectionPool();
  {
    std::lock_guard<std::mutex> lock(pool.mutex);
    if (pool.active > 0) {
      pool.active -= 1;
    }
    if (max_idle_connections > 0 && idle_timeout_ms > 0 &&
        pool.total_idle < kMaxTotalIdleConnections) {
      std::vector<std::unique_ptr<PooledConnection>>& connections =
          pool.idle[connection->key];
      if (connections.size() < static_cast<size_t>(max_idle_connections)) {
        connection->expires_at =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(idle_timeout_ms);
        connections.push_back(std::move(connection));
        pool.total_idle += 1;
      }
    }
  }
}

void DiscardPooledConnection(std::unique_ptr<PooledConnection> connection) {
  if (!connection) {
    return;
  }
  ConnectionPool& pool = GetConnectionPool();
  {
    std::lock_guard<std::mutex> lock(pool.mutex);
    if (pool.active > 0) {
      pool.active -= 1;
    }
  }
}

void CapturePoolInfo(const std::string& key, RequestWork* work) {
  ConnectionPool& pool = GetConnectionPool();
  std::lock_guard<std::mutex> lock(pool.mutex);
  work->pool_enabled = work->options.keep_alive;
  work->pool_idle_connections = pool.total_idle;
  work->pool_active_connections = pool.active;
  work->pool_total_connections = pool.total_idle + pool.active;
  work->pool_max_idle_connections = work->options.max_idle_connections;
  work->pool_idle_timeout_ms = work->options.idle_timeout_ms;
  const auto entry = pool.idle.find(key);
  size_t key_idle = 0;
  if (entry != pool.idle.end()) {
    const auto now = std::chrono::steady_clock::now();
    for (const auto& connection : entry->second) {
      if (connection->expires_at > now) {
        key_idle += 1;
      }
    }
  }
  work->pool_idle_connections_for_key = key_idle;
}

struct PoolConnectionLease {
  std::unique_ptr<PooledConnection> connection;
  bool active = false;

  PoolConnectionLease() = default;
  PoolConnectionLease(const PoolConnectionLease&) = delete;
  PoolConnectionLease& operator=(const PoolConnectionLease&) = delete;

  ~PoolConnectionLease() {
    Discard();
  }

  void Discard() {
    if (active) {
      DiscardPooledConnection(std::move(connection));
      active = false;
    } else {
      connection.reset();
    }
  }

  void Return(int max_idle_connections, int idle_timeout_ms) {
    if (active) {
      ReleasePooledConnection(
          std::move(connection), max_idle_connections, idle_timeout_ms);
      active = false;
    }
  }
};

void ClearConnectionPool() {
  ConnectionPool& pool = GetConnectionPool();
  std::unordered_map<std::string, std::vector<std::unique_ptr<PooledConnection>>> idle;
  {
    std::lock_guard<std::mutex> lock(pool.mutex);
    idle.swap(pool.idle);
    pool.total_idle = 0;
  }
}

bool EstablishPooledConnection(
    const RequestOptions& options,
    const std::chrono::steady_clock::time_point& deadline,
    std::unique_ptr<PooledConnection>* result,
    std::vector<std::string>* attempted,
    std::string* error) {
  const std::vector<int> cipher_suites =
      GetCipherSuites(options.profile, options.preferred_cipher_suites);
  if (cipher_suites.empty()) {
    *error = "No supported cipher suites are available for the selected profile.";
    return false;
  }

  std::vector<std::string> attempt_errors;
  for (const int cipher_suite : cipher_suites) {
    if (std::chrono::steady_clock::now() >= deadline) {
      attempt_errors.push_back("Request timed out before the next cipher-suite attempt.");
      break;
    }
    auto candidate = std::make_unique<PooledConnection>();
    const char* suite_name = tls_cipher_suite_name(cipher_suite);
    const std::string tried_name = suite_name ? suite_name : "unknown";
    attempted->push_back(tried_name);
    candidate->context = new TLS_CTX();
    candidate->connection = new TLS_CONNECT();
    bool retry_with_next_suite = false;
    std::string attempt_error;
    bool succeeded = false;
    {
      StderrCapture capture;
      capture.Start();
      succeeded = RunHandshakeAttempt(
          options,
          options.profile,
          cipher_suite,
          deadline,
          candidate->context,
          candidate->connection,
          &candidate->context_initialized,
          &candidate->connection_initialized,
          &candidate->socket,
          &attempt_error,
          &retry_with_next_suite);
      capture.Stop();
    }
    if (succeeded) {
      const char* protocol = tls_protocol_name(candidate->connection->protocol);
      const char* suite = tls_cipher_suite_name(candidate->connection->cipher_suite);
      candidate->protocol = protocol ? protocol : options.profile;
      candidate->cipher_suite = suite ? suite : "unknown";
      candidate->attempted_cipher_suites = *attempted;
      *result = std::move(candidate);
      return true;
    }
    attempt_errors.push_back(
        tried_name + ": " +
        (attempt_error.empty() ? std::string("GmSSL TLS handshake failed.") : attempt_error));
    const bool timed_out = std::chrono::steady_clock::now() >= deadline;
    candidate.reset();
    if (!retry_with_next_suite || timed_out) {
      break;
    }
  }

  std::string message = "All cipher-suite attempts failed. ";
  for (size_t i = 0; i < attempt_errors.size(); i++) {
    if (i > 0) {
      message += " | ";
    }
    message += attempt_errors[i];
  }
  *error = std::move(message);
  return false;
}

bool OpenNewPooledConnection(
    const RequestOptions& options,
    const std::string& key,
    const std::chrono::steady_clock::time_point& deadline,
    std::unique_ptr<PooledConnection>* connection,
    std::vector<std::string>* attempted,
    std::string* error) {
  attempted->clear();
  if (!EstablishPooledConnection(options, deadline, connection, attempted, error)) {
    return false;
  }
  (*connection)->key = key;
  (*connection)->id = NextConnectionId();
  return true;
}

size_t FindHeaderTerminator(const std::vector<uint8_t>& data, size_t start) {
  if (data.size() < 4 || start > data.size() - 4) {
    return std::string::npos;
  }
  for (size_t i = start; i + 3 < data.size(); i++) {
    if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' &&
        data[i + 3] == '\n') {
      return i;
    }
  }
  return std::string::npos;
}

size_t FindCrlf(const std::vector<uint8_t>& data, size_t start) {
  if (data.size() < 2 || start > data.size() - 2) {
    return std::string::npos;
  }
  for (size_t i = start; i + 1 < data.size(); i++) {
    if (data[i] == '\r' && data[i + 1] == '\n') {
      return i;
    }
  }
  return std::string::npos;
}

bool ParseResponseHead(
    const std::vector<uint8_t>& data,
    size_t offset,
    size_t header_end,
    int* version_minor,
    int* status,
    std::map<std::string, std::string>* headers,
    std::string* error) {
  const std::string block(
      reinterpret_cast<const char*>(data.data()) + offset,
      header_end - offset);
  const size_t first_line_end = block.find("\r\n");
  if (first_line_end == std::string::npos) {
    *error = "Malformed HTTP response: status line is incomplete.";
    return false;
  }
  const std::string status_line = block.substr(0, first_line_end);
  if (status_line.size() < 12 ||
      status_line.compare(0, 7, "HTTP/1.") != 0 ||
      (status_line[7] != '0' && status_line[7] != '1') ||
      status_line[8] != ' ' ||
      (status_line.size() > 12 && status_line[12] != ' ')) {
    *error = "Malformed HTTP response status line.";
    return false;
  }
  for (size_t i = 9; i <= 11; i++) {
    if (status_line[i] < '0' || status_line[i] > '9') {
      *error = "Malformed HTTP response status line.";
      return false;
    }
  }
  const int status_code =
      (status_line[9] - '0') * 100 +
      (status_line[10] - '0') * 10 +
      (status_line[11] - '0');
  if (status_code < 100 || status_code > 599) {
    *error = "Invalid HTTP response status code.";
    return false;
  }
  if (!ParseHeaderBlock(block, first_line_end, headers, error)) {
    return false;
  }
  *version_minor = status_line[7] - '0';
  *status = status_code;
  return true;
}

bool ParseContentLengthHeader(
    const std::string& value,
    size_t* content_length,
    std::string* error) {
  bool seen = false;
  size_t result = 0;
  size_t start = 0;
  while (start <= value.size()) {
    const size_t comma = value.find(',', start);
    const size_t item_end = comma == std::string::npos ? value.size() : comma;
    const std::string item = TrimOws(value.substr(start, item_end - start));
    if (item.empty()) {
      *error = "Invalid Content-Length in HTTP response.";
      return false;
    }
    unsigned long long parsed = 0;
    for (const char character : item) {
      if (character < '0' || character > '9') {
        *error = "Invalid Content-Length in HTTP response.";
        return false;
      }
      parsed = parsed * 10 + static_cast<unsigned long long>(character - '0');
      if (parsed > kMaxResponseBytes) {
        *error = "HTTP response Content-Length exceeds the 16 MiB size limit.";
        return false;
      }
    }
    if (seen && parsed != result) {
      *error = "Conflicting Content-Length headers in HTTP response.";
      return false;
    }
    seen = true;
    result = static_cast<size_t>(parsed);
    if (comma == std::string::npos) {
      break;
    }
    start = comma + 1;
  }
  if (!seen) {
    *error = "Invalid Content-Length in HTTP response.";
    return false;
  }
  *content_length = result;
  return true;
}

enum class ChunkScanResult {
  kIncomplete,
  kComplete,
  kInvalid,
};

ChunkScanResult ScanChunkedBody(
    const std::vector<uint8_t>& data,
    size_t start,
    size_t* end_offset,
    std::string* error) {
  size_t position = start;
  for (;;) {
    const size_t line_end = FindCrlf(data, position);
    if (line_end == std::string::npos) {
      return ChunkScanResult::kIncomplete;
    }
    const std::string line(
        reinterpret_cast<const char*>(data.data()) + position,
        line_end - position);
    const size_t extension = line.find(';');
    const std::string size_text = TrimOws(
        line.substr(0, extension == std::string::npos ? line.size() : extension));
    if (size_text.empty()) {
      *error = "Invalid chunk size in HTTP response.";
      return ChunkScanResult::kInvalid;
    }
    size_t chunk_size = 0;
    for (const char character : size_text) {
      int digit = 0;
      if (character >= '0' && character <= '9') {
        digit = character - '0';
      } else if (character >= 'a' && character <= 'f') {
        digit = character - 'a' + 10;
      } else if (character >= 'A' && character <= 'F') {
        digit = character - 'A' + 10;
      } else {
        *error = "Invalid chunk size in HTTP response.";
        return ChunkScanResult::kInvalid;
      }
      if (chunk_size > (kMaxResponseBytes - static_cast<size_t>(digit)) / 16) {
        *error = "Invalid chunk size in HTTP response.";
        return ChunkScanResult::kInvalid;
      }
      chunk_size = chunk_size * 16 + static_cast<size_t>(digit);
    }
    position = line_end + 2;
    if (chunk_size == 0) {
      if (position + 2 <= data.size() &&
          data[position] == '\r' && data[position + 1] == '\n') {
        *end_offset = position + 2;
        return ChunkScanResult::kComplete;
      }
      const size_t trailer_end = FindHeaderTerminator(data, position);
      if (trailer_end == std::string::npos) {
        return ChunkScanResult::kIncomplete;
      }
      *end_offset = trailer_end + 4;
      return ChunkScanResult::kComplete;
    }
    if (chunk_size > data.size() - position ||
        position + chunk_size + 2 > data.size()) {
      return ChunkScanResult::kIncomplete;
    }
    if (data[position + chunk_size] != '\r' ||
        data[position + chunk_size + 1] != '\n') {
      *error = "Invalid chunk terminator in HTTP response.";
      return ChunkScanResult::kInvalid;
    }
    position += chunk_size + 2;
  }
}

enum class HttpFrameStatus {
  kIncomplete,
  kComplete,
  kCloseDelimited,
  kError,
};

HttpFrameStatus AnalyzeHttpResponse(
    const std::vector<uint8_t>& data,
    const std::string& method,
    size_t* end_offset,
    bool* reusable,
    std::string* error) {
  size_t offset = 0;
  for (;;) {
    const size_t header_end = FindHeaderTerminator(data, offset);
    if (header_end == std::string::npos) {
      return HttpFrameStatus::kIncomplete;
    }
    int version_minor = 1;
    int status = 0;
    std::map<std::string, std::string> headers;
    if (!ParseResponseHead(
            data, offset, header_end, &version_minor, &status, &headers, error)) {
      return HttpFrameStatus::kError;
    }
    const size_t body_start = header_end + 4;
    if (status >= 100 && status < 200 && status != 101) {
      offset = body_start;
      continue;
    }

    bool keep_alive = false;
    const auto connection_header = headers.find("connection");
    if (status != 101) {
      const bool has_close = connection_header != headers.end() &&
                             HeaderHasToken(connection_header->second, "close");
      const bool has_keep_alive = connection_header != headers.end() &&
                                  HeaderHasToken(connection_header->second, "keep-alive");
      keep_alive = !has_close && (version_minor == 1 || has_keep_alive);
    }
    *reusable = keep_alive;

    if (method == "HEAD" || status == 101 || status == 204 ||
        status == 205 || status == 304) {
      *end_offset = body_start;
      return HttpFrameStatus::kComplete;
    }

    const auto transfer_encoding = headers.find("transfer-encoding");
    if (transfer_encoding != headers.end() &&
        HeaderHasToken(transfer_encoding->second, "chunked")) {
      size_t chunk_end = 0;
      const ChunkScanResult scan =
          ScanChunkedBody(data, body_start, &chunk_end, error);
      if (scan == ChunkScanResult::kIncomplete) {
        return HttpFrameStatus::kIncomplete;
      }
      if (scan == ChunkScanResult::kInvalid) {
        return HttpFrameStatus::kError;
      }
      *end_offset = chunk_end;
      return HttpFrameStatus::kComplete;
    }

    const auto content_length_header = headers.find("content-length");
    if (content_length_header != headers.end()) {
      size_t content_length = 0;
      if (!ParseContentLengthHeader(content_length_header->second, &content_length, error)) {
        return HttpFrameStatus::kError;
      }
      if (body_start > data.size() ||
          content_length > data.size() - body_start) {
        return HttpFrameStatus::kIncomplete;
      }
      *end_offset = body_start + content_length;
      return HttpFrameStatus::kComplete;
    }

    *end_offset = data.size();
    *reusable = false;
    return HttpFrameStatus::kCloseDelimited;
  }
}

bool ReceiveHttpResponse(
    TLS_CONNECT* connection,
    const std::string& method,
    std::vector<uint8_t>* response,
    bool* reusable,
    const std::chrono::steady_clock::time_point& deadline,
    std::string* error) {
  *reusable = false;
  uint8_t buffer[8192];

  auto finish_on_peer_close = [&]() -> bool {
    if (response->empty()) {
      *error = "TLS peer closed the connection without sending an HTTP response.";
      return false;
    }
    size_t end_offset = 0;
    bool frame_reusable = false;
    std::string parse_error;
    const HttpFrameStatus status =
        AnalyzeHttpResponse(*response, method, &end_offset, &frame_reusable, &parse_error);
    if (status == HttpFrameStatus::kComplete) {
      response->resize(end_offset);
      *reusable = false;
      return true;
    }
    if (status == HttpFrameStatus::kCloseDelimited) {
      *reusable = false;
      return true;
    }
    *error = "TLS peer closed the connection before the HTTP response was complete.";
    return false;
  };

  for (;;) {
    size_t end_offset = 0;
    bool frame_reusable = false;
    std::string parse_error;
    const HttpFrameStatus status =
        AnalyzeHttpResponse(*response, method, &end_offset, &frame_reusable, &parse_error);
    if (status == HttpFrameStatus::kComplete) {
      response->resize(end_offset);
      *reusable = frame_reusable;
      return true;
    }
    if (status == HttpFrameStatus::kError) {
      *error = parse_error.empty() ? "Malformed HTTP response." : parse_error;
      return false;
    }

    size_t received = 0;
    const int result = tls_recv(connection, buffer, sizeof(buffer), &received);
    if (result == 1) {
      if (received == 0) {
        continue;
      }
      if (received > kMaxResponseBytes - response->size()) {
        *error = "TLS response exceeds the 16 MiB size limit.";
        return false;
      }
      response->insert(response->end(), buffer, buffer + received);
      continue;
    }
    if (result == 0 || result == TLS_ERROR_TCP_CLOSED) {
      return finish_on_peer_close();
    }
    if (result == TLS_ERROR_RECV_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kRead, deadline, error)) {
        continue;
      }
      return false;
    }
    if (result == TLS_ERROR_SEND_AGAIN) {
      if (WaitForSocket(connection->sock, SocketInterest::kWrite, deadline, error)) {
        continue;
      }
      return false;
    }
    *error = "GmSSL TLS receive failed (error " + std::to_string(result) + ").";
    return false;
  }
}

void ExecuteKeepAliveRequest(RequestWork* work) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(work->options.timeout_ms);
  const std::string key = BuildPoolKey(work->options);
  PoolConnectionLease lease;
  std::unique_ptr<PooledConnection> acquired = AcquirePooledConnection(key);
  if (acquired) {
    lease.connection = std::move(acquired);
    lease.active = true;
  }
  bool reused = static_cast<bool>(lease.connection);

  for (int pass = 0; pass < 2; pass++) {
    if (!lease.connection) {
      reused = false;
      work->attempted_cipher_suites.clear();
      std::unique_ptr<PooledConnection> fresh;
      std::string open_error;
      if (!OpenNewPooledConnection(
              work->options,
              key,
              deadline,
              &fresh,
              &work->attempted_cipher_suites,
              &open_error)) {
        work->error = open_error;
        CapturePoolInfo(key, work);
        return;
      }
      ActivatePooledConnection();
      lease.connection = std::move(fresh);
      lease.active = true;
    }

    std::string attempt_error;
    work->response.clear();
    bool reusable = false;
    bool ok = SendRequest(
        lease.connection->connection, work->options.request, deadline, &attempt_error);
    if (ok) {
      ok = ReceiveHttpResponse(
          lease.connection->connection,
          work->options.request_method,
          &work->response,
          &reusable,
          deadline,
          &attempt_error);
    }
    if (ok) {
      work->protocol = lease.connection->protocol;
      work->cipher_suite = lease.connection->cipher_suite;
      work->attempted_cipher_suites = lease.connection->attempted_cipher_suites;
      work->connection_reused = reused;
      work->connection_id = lease.connection->id;
      const bool poolable = reusable && !HttpRequestAsksClose(work->options.request);
      if (poolable && work->options.max_idle_connections > 0) {
        lease.Return(
            work->options.max_idle_connections,
            work->options.idle_timeout_ms);
      } else {
        lease.Discard();
      }
      CapturePoolInfo(key, work);
      return;
    }

    const bool was_reused = reused;
    lease.Discard();
    if (was_reused && work->response.empty() &&
        std::chrono::steady_clock::now() < deadline) {
      work->response.clear();
      continue;
    }
    work->error = attempt_error.empty()
                      ? "Native TLS keep-alive request failed."
                      : attempt_error;
    CapturePoolInfo(key, work);
    return;
  }
}

void ExecuteLegacyRequest(napi_env, void* data) {
  auto* work = static_cast<RequestWork*>(data);
  work->connection_id = NextConnectionId();
  std::unique_ptr<TLS_CTX> context;
  std::unique_ptr<TLS_CONNECT> connection;
  bool context_initialized = false;
  bool connection_initialized = false;
  tls_socket_t socket = tls_socket_invalid();

  try {
    context = std::make_unique<TLS_CTX>();
    connection = std::make_unique<TLS_CONNECT>();
    const std::vector<int> cipher_suites = GetCipherSuites(
        work->options.profile, work->options.preferred_cipher_suites);
    if (cipher_suites.empty()) {
      work->error = "No supported cipher suites are available for the selected profile.";
    } else {
      const auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::milliseconds(work->options.timeout_ms);
      std::vector<std::string> attempt_errors;
      for (const int cipher_suite : cipher_suites) {
        const char* suite_name = tls_cipher_suite_name(cipher_suite);
        work->attempted_cipher_suites.push_back(
            suite_name ? suite_name : "unknown");
        bool retry_with_next_suite = false;
        StderrCapture capture;
        capture.Start();
        const bool succeeded = RunRequest(
            work,
            context.get(),
            connection.get(),
            &context_initialized,
            &connection_initialized,
            &socket,
            cipher_suite,
            deadline,
            &retry_with_next_suite);

        if (connection_initialized) {
          tls_cleanup(connection.get());
          connection_initialized = false;
        }
        if (context_initialized) {
          tls_ctx_cleanup(context.get());
          context_initialized = false;
        }
        if (tls_socket_is_valid(socket)) {
          tls_socket_close(socket);
          socket = tls_socket_invalid();
        }
        capture.Stop();

        if (succeeded) {
          break;
        }

        attempt_errors.push_back(
            work->attempted_cipher_suites.back() + ": " + work->error);
        work->error.clear();
        if (!retry_with_next_suite ||
            std::chrono::steady_clock::now() >= deadline) {
          break;
        }
      }

      if (work->cipher_suite.empty()) {
        work->error = "All cipher-suite attempts failed. ";
        for (size_t i = 0; i < attempt_errors.size(); i++) {
          if (i > 0) {
            work->error += " | ";
          }
          work->error += attempt_errors[i];
        }
      }
    }
  } catch (const std::exception& exception) {
    work->error = std::string("Native GmSSL request failed: ") + exception.what();
  } catch (...) {
    work->error = "Native GmSSL request failed with an unknown native exception.";
  }

  if (connection_initialized) {
    tls_cleanup(connection.get());
  }
  if (context_initialized) {
    tls_ctx_cleanup(context.get());
  }
  if (tls_socket_is_valid(socket)) {
    tls_socket_close(socket);
  }
  CapturePoolInfo(BuildPoolKey(work->options), work);
}

void ExecuteRequest(napi_env env, void* data) {
  auto* work = static_cast<RequestWork*>(data);
  try {
    if (!InitializeSocketLibrary(&work->error)) {
      return;
    }
    if (work->options.keep_alive) {
      ExecuteKeepAliveRequest(work);
    } else {
      ExecuteLegacyRequest(env, data);
    }
  } catch (const std::exception& exception) {
    work->error = std::string("Native GmSSL request failed: ") + exception.what();
  } catch (...) {
    work->error = "Native GmSSL request failed with an unknown native exception.";
  }
}

void AddUnique(std::vector<std::string>* values, const std::string& value) {
  if (std::find(values->begin(), values->end(), value) == values->end()) {
    values->push_back(value);
  }
}

void ExecuteProbe(napi_env, void* data) {
  auto* work = static_cast<ProbeWork*>(data);
  try {
    if (!InitializeSocketLibrary(&work->error)) {
      return;
    }

    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(work->options.timeout_ms);
    const char* profiles[] = {"tls13", "tls12", "tlcp"};
    for (const char* profile : profiles) {
      const std::vector<int> cipher_suites = GetCipherSuites(
          profile, work->options.preferred_cipher_suites);
      for (const int cipher_suite : cipher_suites) {
        ProbeAttemptResult attempt;
        attempt.profile = profile;
        attempt.protocol = ProfileProtocolName(profile);
        const char* suite_name = tls_cipher_suite_name(cipher_suite);
        attempt.cipher_suite = suite_name ? suite_name : "unknown";

        if (std::chrono::steady_clock::now() >= deadline) {
          attempt.error = "Probe timed out before this cipher-suite attempt.";
          work->attempts.push_back(std::move(attempt));
          continue;
        }

        auto context = std::make_unique<TLS_CTX>();
        auto connection = std::make_unique<TLS_CONNECT>();
        bool context_initialized = false;
        bool connection_initialized = false;
        tls_socket_t socket = tls_socket_invalid();
        std::string attempt_error;
        bool retry_with_next_suite = false;

        StderrCapture capture;
        capture.Start();
        const bool succeeded = RunHandshakeAttempt(
            work->options,
            profile,
            cipher_suite,
            deadline,
            context.get(),
            connection.get(),
            &context_initialized,
            &connection_initialized,
            &socket,
            &attempt_error,
            &retry_with_next_suite);

        if (succeeded) {
          attempt.supported = true;
          const char* negotiated_protocol = tls_protocol_name(connection->protocol);
          const char* negotiated_suite =
              tls_cipher_suite_name(connection->cipher_suite);
          attempt.negotiated_protocol =
              negotiated_protocol ? negotiated_protocol : attempt.protocol;
          attempt.negotiated_cipher_suite =
              negotiated_suite ? negotiated_suite : attempt.cipher_suite;
          AddUnique(&work->protocols, attempt.protocol);
          AddUnique(&work->cipher_suites, attempt.negotiated_cipher_suite);
        } else {
          attempt.error =
              attempt_error.empty() ? "GmSSL TLS handshake failed." : attempt_error;
        }

        if (connection_initialized) {
          tls_cleanup(connection.get());
        }
        if (context_initialized) {
          tls_ctx_cleanup(context.get());
        }
        if (tls_socket_is_valid(socket)) {
          tls_socket_close(socket);
        }
        capture.Stop();
        work->attempts.push_back(std::move(attempt));
      }
    }
  } catch (const std::exception& exception) {
    work->error = std::string("Native GmSSL probe failed: ") + exception.what();
  } catch (...) {
    work->error = "Native GmSSL probe failed with an unknown native exception.";
  }
}

napi_value CreateStringArray(napi_env env, const std::vector<std::string>& values) {
  napi_value array;
  if (napi_create_array_with_length(env, values.size(), &array) != napi_ok) {
    return nullptr;
  }
  for (size_t i = 0; i < values.size(); i++) {
    napi_value item;
    if (napi_create_string_utf8(
            env, values[i].c_str(), values[i].size(), &item) != napi_ok ||
        napi_set_element(env, array, static_cast<uint32_t>(i), item) != napi_ok) {
      return nullptr;
    }
  }
  return array;
}

napi_value CreateProbeResult(napi_env env, const ProbeWork& work) {
  napi_value result;
  napi_value host;
  napi_value port;
  napi_value server_name;
  napi_value protocols;
  napi_value cipher_suites;
  napi_value attempts;
  if (napi_create_object(env, &result) != napi_ok ||
      napi_create_string_utf8(
          env, work.options.host.c_str(), work.options.host.size(), &host) != napi_ok ||
      napi_create_uint32(env, static_cast<uint32_t>(work.options.port), &port) != napi_ok ||
      napi_create_string_utf8(
          env,
          work.options.server_name.c_str(),
          work.options.server_name.size(),
          &server_name) != napi_ok ||
      napi_create_array_with_length(
          env, work.attempts.size(), &attempts) != napi_ok ||
      napi_set_named_property(env, result, "host", host) != napi_ok ||
      napi_set_named_property(env, result, "port", port) != napi_ok ||
      napi_set_named_property(env, result, "serverName", server_name) != napi_ok) {
    return nullptr;
  }

  protocols = CreateStringArray(env, work.protocols);
  cipher_suites = CreateStringArray(env, work.cipher_suites);
  if (!protocols || !cipher_suites ||
      napi_set_named_property(env, result, "protocols", protocols) != napi_ok ||
      napi_set_named_property(env, result, "cipherSuites", cipher_suites) != napi_ok) {
    return nullptr;
  }

  for (size_t i = 0; i < work.attempts.size(); i++) {
    const ProbeAttemptResult& attempt = work.attempts[i];
    napi_value attempt_object;
    napi_value profile;
    napi_value protocol;
    napi_value cipher_suite;
    napi_value supported;
    if (napi_create_object(env, &attempt_object) != napi_ok ||
        napi_create_string_utf8(
            env, attempt.profile.c_str(), attempt.profile.size(), &profile) != napi_ok ||
        napi_create_string_utf8(
            env, attempt.protocol.c_str(), attempt.protocol.size(), &protocol) != napi_ok ||
        napi_create_string_utf8(
            env,
            attempt.cipher_suite.c_str(),
            attempt.cipher_suite.size(),
            &cipher_suite) != napi_ok ||
        napi_get_boolean(env, attempt.supported, &supported) != napi_ok ||
        napi_set_named_property(env, attempt_object, "profile", profile) != napi_ok ||
        napi_set_named_property(env, attempt_object, "protocol", protocol) != napi_ok ||
        napi_set_named_property(env, attempt_object, "cipherSuite", cipher_suite) != napi_ok ||
        napi_set_named_property(env, attempt_object, "supported", supported) != napi_ok) {
      return nullptr;
    }

    if (attempt.supported) {
      napi_value negotiated_protocol;
      napi_value negotiated_cipher_suite;
      if (napi_create_string_utf8(
              env,
              attempt.negotiated_protocol.c_str(),
              attempt.negotiated_protocol.size(),
              &negotiated_protocol) != napi_ok ||
          napi_create_string_utf8(
              env,
              attempt.negotiated_cipher_suite.c_str(),
              attempt.negotiated_cipher_suite.size(),
              &negotiated_cipher_suite) != napi_ok ||
          napi_set_named_property(
              env, attempt_object, "negotiatedProtocol", negotiated_protocol) != napi_ok ||
          napi_set_named_property(
              env,
              attempt_object,
              "negotiatedCipherSuite",
              negotiated_cipher_suite) != napi_ok) {
        return nullptr;
      }
    } else {
      napi_value error;
      if (napi_create_string_utf8(
              env, attempt.error.c_str(), attempt.error.size(), &error) != napi_ok ||
          napi_set_named_property(env, attempt_object, "error", error) != napi_ok) {
        return nullptr;
      }
    }

    if (napi_set_element(
            env, attempts, static_cast<uint32_t>(i), attempt_object) != napi_ok) {
      return nullptr;
    }
  }

  if (napi_set_named_property(env, result, "attempts", attempts) != napi_ok) {
    return nullptr;
  }
  return result;
}

void CompleteProbe(napi_env env, napi_status status, void* data) {
  auto* work = static_cast<ProbeWork*>(data);
  if (status != napi_ok && work->error.empty()) {
    work->error = "Node.js cancelled the native TLS probe.";
  }

  if (!work->error.empty()) {
    napi_value error;
    if (napi_create_string_utf8(env, work->error.c_str(), work->error.size(), &error) == napi_ok &&
        napi_create_error(env, nullptr, error, &error) == napi_ok) {
      napi_reject_deferred(env, work->deferred, error);
    } else {
      napi_value fallback_message;
      napi_create_string_utf8(
          env, "Native TLS probe failed.", NAPI_AUTO_LENGTH, &fallback_message);
      napi_create_error(env, nullptr, fallback_message, &error);
      napi_reject_deferred(env, work->deferred, error);
    }
  } else {
    napi_value result = CreateProbeResult(env, *work);
    if (result) {
      napi_resolve_deferred(env, work->deferred, result);
    } else {
      napi_value error;
      napi_create_string_utf8(
          env, "Could not create the TLS probe result object.", NAPI_AUTO_LENGTH, &error);
      napi_create_error(env, nullptr, error, &error);
      napi_reject_deferred(env, work->deferred, error);
    }
  }

  napi_delete_async_work(env, work->work);
  delete work;
}

napi_value CreateConnectionPoolInfo(napi_env env, const RequestWork& work) {
  napi_value result;
  napi_value enabled;
  napi_value idle_connections;
  napi_value active_connections;
  napi_value total_connections;
  napi_value idle_connections_for_key;
  napi_value max_idle_connections;
  napi_value idle_timeout_ms;
  if (napi_create_object(env, &result) != napi_ok ||
      napi_get_boolean(env, work.pool_enabled, &enabled) != napi_ok ||
      napi_create_uint32(
          env,
          static_cast<uint32_t>(work.pool_idle_connections),
          &idle_connections) != napi_ok ||
      napi_create_uint32(
          env,
          static_cast<uint32_t>(work.pool_active_connections),
          &active_connections) != napi_ok ||
      napi_create_uint32(
          env,
          static_cast<uint32_t>(work.pool_total_connections),
          &total_connections) != napi_ok ||
      napi_create_uint32(
          env,
          static_cast<uint32_t>(work.pool_idle_connections_for_key),
          &idle_connections_for_key) != napi_ok ||
      napi_create_uint32(
          env,
          static_cast<uint32_t>(work.pool_max_idle_connections),
          &max_idle_connections) != napi_ok ||
      napi_create_uint32(
          env,
          static_cast<uint32_t>(work.pool_idle_timeout_ms),
          &idle_timeout_ms) != napi_ok ||
      napi_set_named_property(env, result, "enabled", enabled) != napi_ok ||
      napi_set_named_property(env, result, "idleConnections", idle_connections) != napi_ok ||
      napi_set_named_property(env, result, "activeConnections", active_connections) != napi_ok ||
      napi_set_named_property(env, result, "totalConnections", total_connections) != napi_ok ||
      napi_set_named_property(
          env, result, "idleConnectionsForKey", idle_connections_for_key) != napi_ok ||
      napi_set_named_property(
          env, result, "maxIdleConnections", max_idle_connections) != napi_ok ||
      napi_set_named_property(env, result, "idleTimeoutMs", idle_timeout_ms) != napi_ok) {
    return nullptr;
  }
  return result;
}

napi_value CreateResult(napi_env env, const RequestWork& work) {
  napi_value result;
  napi_value response;
  napi_value protocol;
  napi_value cipher_suite;
  napi_value attempted_cipher_suites;
  napi_value connection_reused;
  napi_value connection_id;
  napi_value connection_pool;
  if (napi_create_object(env, &result) != napi_ok ||
      napi_create_array_with_length(
          env, work.attempted_cipher_suites.size(), &attempted_cipher_suites) != napi_ok ||
      napi_create_buffer_copy(
          env,
          work.response.size(),
          work.response.empty() ? nullptr : work.response.data(),
          nullptr,
          &response) != napi_ok ||
      napi_create_string_utf8(
          env, work.protocol.c_str(), work.protocol.size(), &protocol) != napi_ok ||
      napi_create_string_utf8(
          env, work.cipher_suite.c_str(), work.cipher_suite.size(), &cipher_suite) != napi_ok ||
      napi_get_boolean(env, work.connection_reused, &connection_reused) != napi_ok ||
      napi_create_double(
          env, static_cast<double>(work.connection_id), &connection_id) != napi_ok ||
      napi_set_named_property(env, result, "data", response) != napi_ok ||
      napi_set_named_property(env, result, "protocol", protocol) != napi_ok ||
      napi_set_named_property(env, result, "cipherSuite", cipher_suite) != napi_ok ||
      napi_set_named_property(
          env, result, "attemptedCipherSuites", attempted_cipher_suites) != napi_ok ||
      napi_set_named_property(
          env, result, "connectionReused", connection_reused) != napi_ok ||
      napi_set_named_property(env, result, "connectionId", connection_id) != napi_ok) {
    return nullptr;
  }
  connection_pool = CreateConnectionPoolInfo(env, work);
  if (!connection_pool ||
      napi_set_named_property(env, result, "connectionPool", connection_pool) != napi_ok) {
    return nullptr;
  }
  for (size_t i = 0; i < work.attempted_cipher_suites.size(); i++) {
    napi_value suite;
    if (napi_create_string_utf8(
            env,
            work.attempted_cipher_suites[i].c_str(),
            work.attempted_cipher_suites[i].size(),
            &suite) != napi_ok ||
        napi_set_element(env, attempted_cipher_suites, i, suite) != napi_ok) {
      return nullptr;
    }
  }
  return result;
}

void CompleteRequest(napi_env env, napi_status status, void* data) {
  auto* work = static_cast<RequestWork*>(data);
  if (status != napi_ok && work->error.empty()) {
    work->error = "Node.js cancelled the native TLS request.";
  }

  if (!work->error.empty()) {
    napi_value error;
    if (napi_create_string_utf8(env, work->error.c_str(), work->error.size(), &error) == napi_ok &&
        napi_create_error(env, nullptr, error, &error) == napi_ok) {
      napi_reject_deferred(env, work->deferred, error);
    } else {
      napi_value fallback_message;
      napi_create_string_utf8(
          env, "Native TLS request failed.", NAPI_AUTO_LENGTH, &fallback_message);
      napi_create_error(env, nullptr, fallback_message, &error);
      napi_reject_deferred(env, work->deferred, error);
    }
  } else {
    napi_value result = CreateResult(env, *work);
    if (result) {
      napi_resolve_deferred(env, work->deferred, result);
    } else {
      napi_value error;
      napi_create_string_utf8(env, "Could not create the TLS response object.", NAPI_AUTO_LENGTH, &error);
      napi_create_error(env, nullptr, error, &error);
      napi_reject_deferred(env, work->deferred, error);
    }
  }

  napi_delete_async_work(env, work->work);
  delete work;
}

napi_value Request(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc != 1) {
    return ThrowTypeError(env, "request(options) requires exactly one options object.");
  }

  auto* work = new (std::nothrow) RequestWork();
  if (!work) {
    return ThrowError(env, "Unable to allocate native TLS request state.");
  }
  if (!ParseOptions(env, argv[0], &work->options, &work->error)) {
    const std::string error = work->error;
    delete work;
    return ThrowTypeError(env, error.c_str());
  }

  napi_value promise;
  napi_value resource_name;
  if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
      napi_create_string_utf8(env, "gmssl:request", NAPI_AUTO_LENGTH, &resource_name) != napi_ok ||
      napi_create_async_work(
          env, nullptr, resource_name, ExecuteRequest, CompleteRequest, work, &work->work) != napi_ok) {
    delete work;
    return ThrowError(env, "Unable to create the asynchronous native TLS request.");
  }
  if (napi_queue_async_work(env, work->work) != napi_ok) {
    napi_delete_async_work(env, work->work);
    delete work;
    return ThrowError(env, "Unable to queue the asynchronous native TLS request.");
  }
  return promise;
}

napi_value Probe(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc != 1) {
    return ThrowTypeError(env, "probe(options) requires exactly one options object.");
  }

  auto* work = new (std::nothrow) ProbeWork();
  if (!work) {
    return ThrowError(env, "Unable to allocate native TLS probe state.");
  }
  if (!ParseProbeOptions(env, argv[0], &work->options, &work->error)) {
    const std::string error = work->error;
    delete work;
    return ThrowTypeError(env, error.c_str());
  }

  napi_value promise;
  napi_value resource_name;
  if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
      napi_create_string_utf8(env, "gmssl:probe", NAPI_AUTO_LENGTH, &resource_name) != napi_ok ||
      napi_create_async_work(
          env, nullptr, resource_name, ExecuteProbe, CompleteProbe, work, &work->work) != napi_ok) {
    delete work;
    return ThrowError(env, "Unable to create the asynchronous native TLS probe.");
  }
  if (napi_queue_async_work(env, work->work) != napi_ok) {
    napi_delete_async_work(env, work->work);
    delete work;
    return ThrowError(env, "Unable to queue the asynchronous native TLS probe.");
  }
  return promise;
}

napi_value ClearPool(napi_env env, napi_callback_info) {
  ClearConnectionPool();
  napi_value result;
  if (napi_get_undefined(env, &result) != napi_ok) {
    return nullptr;
  }
  return result;
}

napi_value Initialize(napi_env env, napi_value exports) {
  napi_property_descriptor properties[] = {
      {"request", nullptr, Request, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"probe", nullptr, Probe, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"clearConnectionPool", nullptr, ClearPool, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  if (napi_define_properties(env, exports, 3, properties) != napi_ok) {
    return ThrowError(env, "Unable to initialize the GmSSL TLS addon.");
  }
  return exports;
}

}  // namespace

NAPI_MODULE(gmssl_tls, Initialize)
