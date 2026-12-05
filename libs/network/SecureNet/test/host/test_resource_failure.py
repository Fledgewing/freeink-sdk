"""Production handshake/connection control with scripted TLS failures; no sockets."""
from pathlib import Path
import subprocess
import tempfile
root = Path(__file__).resolve().parents[2]
source = (root / 'src/SecureClient.cpp').read_text()
def method(signature):
    start = source.index(signature)
    return source[start:source.index('\n}', start) + 2]
code = r'''
#include <cassert>
#include <cstdint>
#include <cstring>
#define FREEINK_NET_HOSTNAME_EVIDENCE
#define FREEINK_NET_RESOURCE_EVIDENCE
#define WOLFSSL_SUCCESS 1
#define MEMORY_E -125
#define MP_MEM -2
#define DOMAIN_NAME_MISMATCH -322
#define WOLFSSL_VERIFY_NONE 0
#define WOLFSSL_FILETYPE_PEM 1
#define WOLFSSL_SNI_HOST_NAME 0
struct WOLFSSL_METHOD {}; struct WOLFSSL_CTX {}; struct WOLFSSL {};
int error = 0, attempts = 0, methods = 0; bool resolve = true, tcp = true, cancelOnConnect = false, canceled = false;
struct SerialType { operator bool() const { return false; } template<class... T> void printf(const char*, T...) {} void println(const char*) {} } Serial;
struct Esp { unsigned getFreeHeap() const { return 99999; } unsigned getMaxAllocHeap() const { return 2292; } } ESP;
uint32_t millis() { return 1; } void delay(unsigned) {}
WOLFSSL_METHOD* wolfSSLv23_client_method() { ++methods; return new WOLFSSL_METHOD; }
WOLFSSL_METHOD* wolfTLSv1_2_client_method() { ++methods; return new WOLFSSL_METHOD; }
WOLFSSL_CTX* wolfSSL_CTX_new(WOLFSSL_METHOD* m) { delete m; --methods; static WOLFSSL_CTX c; return &c; }
void wolfSSL_CTX_set_verify(WOLFSSL_CTX*, int, void*) {}
void wolfSSL_CTX_load_verify_buffer(WOLFSSL_CTX*, const unsigned char*, size_t, int) {}
void wolfSSL_SetIORecv(WOLFSSL_CTX*, int) {} void wolfSSL_SetIOSend(WOLFSSL_CTX*, int) {}
WOLFSSL* wolfSSL_new(WOLFSSL_CTX*) { static WOLFSSL s; return &s; }
void wolfSSL_SetIOReadCtx(WOLFSSL*, void*) {} void wolfSSL_SetIOWriteCtx(WOLFSSL*, void*) {}
void wolfSSL_UseSNI(WOLFSSL*, int, const char*, size_t) {}
void wolfSSL_check_domain_name(WOLFSSL*, const char*) {}
int wolfSSL_connect(WOLFSSL*) { ++attempts; return error ? 0 : 1; }
int wolfSSL_get_error(WOLFSSL*, int) { return error; }
const char* wolfSSL_get_version(WOLFSSL*) { return "test"; }
const char* wolfSSL_get_cipher(WOLFSSL*) { return "test"; }
bool isWantIo(int) { return false; }
int wcRecv = 0, wcSend = 0;
#define WOLFSSL_ERROR_ZERO_RETURN 6
int wolfSSL_read(WOLFSSL*, uint8_t*, size_t) { return error ? -1 : 1; }
int wolfSSL_write(WOLFSSL*, const uint8_t*, size_t n) { return error ? -1 : int(n); }
bool hostResolves(const char*) { return resolve; }
struct Wire { void stop() {} void setConnectionTimeout(unsigned) {} bool connect(const char*, uint16_t) { canceled = cancelOnConnect; return tcp; } bool connected() const { return true; } };
class SecureClient {
public:
 bool _resourceFailure = false, _aborted = false, _hostnameMismatch = false, _tcpConnected = false, _connected = false, _insecure = false;
 const char* _rootCA = nullptr; void* _ctx = nullptr; void* _ssl = nullptr; Wire _transport;
 bool hostnameMismatch() const { return _hostnameMismatch; }
 bool abortRequested() { return _aborted || canceled; }
 void stop() { _connected = false; }
 unsigned getTimeout() const { return 15000; }
 int connectWithMethod(const char*, uint16_t, bool, const char*);
 int connect(const char*, uint16_t);
 int read(uint8_t*, size_t);
 size_t write(const uint8_t*, size_t);
};
'''
code += method('int SecureClient::connectWithMethod(') + '\n' + method('int SecureClient::connect(const char* host, uint16_t port)')
code += '\n' + method('int SecureClient::read(uint8_t* buf, size_t size)')
code += '\n' + method('size_t SecureClient::write(const uint8_t* buf, size_t size)')
code += r'''
int main() {
 SecureClient client;
 tcp = false;
 for (unsigned i = 0; i < 10; ++i) {
   assert(!client.connect("synthetic.invalid", 443));
   assert(methods == 0); // A failed TCP connect cannot pin a caller's TLS arena.
 }
 tcp = true; cancelOnConnect = true;
 assert(!client.connect("synthetic.invalid", 443));
 assert(methods == 0); // Cancellation after TCP setup owns no method either.
 cancelOnConnect = canceled = false;
 error = MEMORY_E;
 assert(!client.connect("synthetic.invalid", 443));
 assert(client._resourceFailure && attempts == 1);
 error = 0;
 assert(client.connect("synthetic.invalid", 443));
 assert(!client._resourceFailure);
 error = MEMORY_E;
 uint8_t buffer[16];
 assert(client.read(buffer, sizeof(buffer)) == -1);
 assert(client._resourceFailure); // bulk OOM after successful handshake
 client.stop();
 assert(client._resourceFailure); // teardown preserves evidence
 error = 0;
 assert(client.connect("synthetic.invalid", 443));
 assert(!client._resourceFailure);
 error = MEMORY_E;
 assert(client.write(buffer, sizeof(buffer)) == 0);
 assert(client._resourceFailure); // request-write OOM is local too
 error = 0;
 assert(client.connect("synthetic.invalid", 443));
 assert(!client._resourceFailure);
 attempts = 0;
 error = DOMAIN_NAME_MISMATCH;
 assert(!client.connect("library.invalid", 443));
 assert(client.hostnameMismatch() && attempts == 1); // Never retry a mismatched identity.
 error = -188; attempts = 0;
 assert(!client.connect("library.invalid", 443));
 assert(!client.hostnameMismatch() && attempts == 2); // Generic TLS failure retains fallback.
 error = 0; attempts = 0;
 assert(client.connect("library.invalid", 443));
 assert(!client.hostnameMismatch() && attempts == 1);
 client._hostnameMismatch = true; resolve = false;
 assert(!client.connect("library.invalid", 443));
 assert(!client.hostnameMismatch()); // DNS failure cannot inherit old evidence.
}
'''
with tempfile.TemporaryDirectory(prefix='hostname-evidence-') as directory:
    src = Path(directory) / 'test.cpp'; binary = Path(directory) / 'test'
    src.write_text(code)
    subprocess.run(['c++', '-std=c++17', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print('hostname mismatch, generic failure, retry, success and stale-evidence reset PASS')
