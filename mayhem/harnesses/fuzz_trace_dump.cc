// Fuzz rr's trace-directory reader through `rr dump -b -m -p -e <trace-dir>`.
//
// A trace directory is what `rr record` writes and `rr pack` moves between
// machines; `rr dump`, `rr ps` and `rr traceinfo` read it back with
// TraceReader (src/TraceStream.cc) over CompressedReader block streams
// (src/CompressedReader.cc, brotli). The input is one file holding the five
// trace files, split here into a fresh temp directory:
//
//   u32le len | version   (TRACE_VERSION "\n" + packed capnp Header)
//   u32le len | events    (CompressedWriter stream of packed trace::Frame)
//   u32le len | data      (CompressedWriter stream of raw memory records)
//   u32le len | mmaps     (CompressedWriter stream of packed trace::MMap)
//   rest      | tasks     (CompressedWriter stream of packed trace::TaskEvent)
//
// A length past the end of the input takes what is left; the files after it
// are empty. The dump command then runs on the directory exactly as the CLI
// does (Command lookup + run()), dumping frames, syscallbuf contents, raw
// data metadata, mmaps and task events.
//
// rr exit()s on a missing/unsupported version (TraceReader ctor, EX_DATAERR)
// and on CLEAN_FATAL, so this is an AFL file-input program (afl: true) with
// its own main(), like fuzz-gdb-protocol: an exit ends one execution, it is
// not a finding. The reader rejects malformed streams by throwing: capnp
// throws kj::Exception on a malformed message, and CompressedReaderInputStream
// throws rr's IOException (src/TraceStream.cc:173, private to that file, so
// it can only be caught with `...`) on a truncated or corrupt block stream.
// rr's dump path has no handler for either, so the harness catches them and
// ends the execution cleanly. Everything else (ASan, UBSan, FATAL/ASSERT
// aborts in rr, std:: exceptions) is reported. The same binary is the reproducer.
//
// State kept across inputs: none. Each execution is a new process with its
// own mkdtemp() directory; it is removed on return and exit() (atexit), and
// left behind only when a sanitizer or FATAL aborts the process.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kj/exception.h>

#include <exception>

#include <string>
#include <vector>

#include "Command.h"

using namespace rr;

static const char* const kFiles[] = { "version", "events", "data", "mmaps", "tasks" };
static const size_t kNumFiles = sizeof(kFiles) / sizeof(kFiles[0]);

static std::string g_dir;

static void cleanup() {
  if (g_dir.empty()) return;
  for (size_t i = 0; i < kNumFiles; ++i) {
    unlink((g_dir + "/" + kFiles[i]).c_str());
  }
  rmdir(g_dir.c_str());
  g_dir.clear();
}

static bool write_file(const std::string& path, const uint8_t* p, size_t n) {
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return false;
  while (n > 0) {
    ssize_t w = write(fd, p, n);
    if (w <= 0) break;
    p += w;
    n -= w;
  }
  close(fd);
  return true;
}

int main(int argc, char** argv) {
  FILE* f = argc > 1 ? fopen(argv[1], "rb") : stdin;
  if (!f) {
    perror("fopen");
    return 1;
  }
  std::vector<uint8_t> buf;
  uint8_t chunk[65536];
  size_t n;
  while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
    buf.insert(buf.end(), chunk, chunk + n);
  }
  if (f != stdin) fclose(f);

  const char* tmp = getenv("TMPDIR");
  std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/rr-trace-XXXXXX";
  std::vector<char> dirbuf(tmpl.begin(), tmpl.end());
  dirbuf.push_back(0);
  if (!mkdtemp(dirbuf.data())) {
    perror("mkdtemp");
    return 1;
  }
  g_dir = dirbuf.data();
  // rr exit()s on bad traces; remove the directory on that path too.
  atexit(cleanup);

  size_t off = 0;
  for (size_t i = 0; i < kNumFiles; ++i) {
    size_t len = buf.size() - off;
    if (i + 1 < kNumFiles) {
      if (buf.size() - off >= 4) {
        uint32_t l = (uint32_t)buf[off] | ((uint32_t)buf[off + 1] << 8) |
                     ((uint32_t)buf[off + 2] << 16) | ((uint32_t)buf[off + 3] << 24);
        off += 4;
        len = buf.size() - off;
        if (l < len) len = l;
      } else {
        off = buf.size();
        len = 0;
      }
    }
    if (!write_file(g_dir + "/" + kFiles[i], buf.data() + off, len)) {
      perror("write trace file");
      return 1;
    }
    off += len;
  }

  Command* cmd = Command::command_for_name("dump");
  if (!cmd) {
    fprintf(stderr, "rr dump command not linked\n");
    return 1;
  }
  std::vector<std::string> args = { "-b", "-m", "-p", "-e", g_dir };
  try {
    cmd->run(args);
  } catch (const kj::Exception&) {
    // capnp rejected a malformed message.
  } catch (const std::exception&) {
    // Anything from the standard library (out_of_range, length_error,
    // bad_alloc, ...) would std::terminate the real `rr dump`: rethrow it so
    // it stays uncaught and aborts here too. IOException is not one.
    throw;
  } catch (...) {
    // rr's IOException: truncated/corrupt CompressedReader stream.
  }
  fflush(stdout);
  return 0;
}
