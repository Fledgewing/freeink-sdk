"""Production streaming reader frames must fit inside a small caller task stack."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
source = (Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / 'include/SecureHttpClient.h').read_text()
def method(signature):
    start = source.index(signature)
    return source[start:source.index('\n  }', start) + 4]
code = r'''
#include <cstdint>
#include <cstddef>
#include <memory>
#include <functional>
#include <new>
#include <cassert>
using DataCallback = std::function<bool(const uint8_t*, size_t)>;
using AbortCallback = std::function<bool()>;
unsigned long tick = 0;
unsigned long millis() { return tick; }
void delay(unsigned long n) { tick += n; }
struct Client {
 size_t remaining = 8193;
 int read(uint8_t* out, size_t n) {
   if (n > remaining) n = remaining;
   for (size_t i = 0; i < n; ++i) out[i] = 'x';
   remaining -= n; return n;
 }
 bool connected() { return remaining; } int available() { return remaining; }
};
struct SecureHttpClient {
 static constexpr size_t READ_CHUNK = 2048;
 std::unique_ptr<uint8_t[]> _bodyReadBuffer;
 bool _bodyBufferFailure = false;
 unsigned long _timeoutMs = 100;
 unsigned long bodyIdleTimeout() const { return _timeoutMs; }
 bool isAborted(const AbortCallback& cb) { return cb && cb(); }
 bool emitBody(const DataCallback& cb, const uint8_t* p, size_t n) { return cb(p,n); }
'''
for signature in ('  bool bodyReadBuffer()', '  bool readFixed(', '  bool readUntilClose('):
    if signature in source:
        code += method(signature) + '\n'
code += r'''
};
int main() {
 for (bool fixed : {false,true}) {
  Client wire; SecureHttpClient http; size_t bytes = 0;
  DataCallback sink = [&](const uint8_t* p, size_t n) { assert(p[0] == 'x'); bytes += n; return true; };
  assert(fixed ? http.readFixed(wire, 8193, sink) : http.readUntilClose(wire, sink));
  assert(bytes == 8193);
 }
}
'''
with tempfile.TemporaryDirectory(prefix='securenet-stack-') as directory:
    path = Path(directory)
    (path / 'test.cpp').write_text(code)
    subprocess.run(['c++','-std=c++17','-O2','-fno-inline','-fstack-usage',str(path/'test.cpp'),
                    '-o',str(path/'test')], check=True, cwd=path)
    subprocess.run([str(path/'test')], check=True)
    frames = []
    for report in path.glob('*.su'):
        for line in report.read_text().splitlines():
            if re.search(r'readFixed|readUntilClose', line):
                size = int(line.split('\t')[1])
                assert size <= 512, line
                frames.append(size)
    assert len(frames) >= 2, 'compiler did not report both production reader frames'
    print('Production HTTP reader stack frames:', frames, 'PASS (<=512 bytes)')
