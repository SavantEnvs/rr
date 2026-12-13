// Fuzz rr's ELF + DWARF readers through `rr explicit-sources <file>`.
//
// The input is written to a fresh temp file in $TMPDIR and handed to the
// explicit-sources command exactly as the CLI would (Command lookup +
// run({path})). That reads the build-id note (ElfReader), then the
// DWARF debug info (Dwarf.cc: abbrevs, CUs, DIEs, line tables, str offsets,
// compressed sections) to list the source files. It never touches a trace
// or ptrace.
//
// State kept across inputs: none written by the harness; the temp file is
// removed after each input.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "Command.h"

using namespace rr;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const char* tmp = getenv("TMPDIR");
  std::string path = std::string(tmp && *tmp ? tmp : "/tmp") + "/rr-elf-XXXXXX";
  std::vector<char> buf(path.begin(), path.end());
  buf.push_back(0);
  int fd = mkstemp(buf.data());
  if (fd < 0) return 0;
  size_t off = 0;
  while (off < size) {
    ssize_t n = write(fd, data + off, size - off);
    if (n <= 0) break;
    off += n;
  }
  close(fd);

  Command* cmd = Command::command_for_name("explicit-sources");
  if (cmd) {
    std::vector<std::string> args = { std::string(buf.data()) };
    cmd->run(args);
    fflush(stdout);
  }
  unlink(buf.data());
  return 0;
}
