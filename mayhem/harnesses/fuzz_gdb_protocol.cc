// Fuzz rr's gdb remote-serial-protocol server (GdbServerConnection).
//
// The fuzz input is the raw byte stream a debugger would send over the
// socket rr listens on for `rr replay -s` / `rr replay` with gdb. The
// connection's socket is private and only set by accept(), so each input
// goes through a fresh loopback unix socket: a writer thread connects,
// writes the bytes, shuts down its write side and drains rr's replies,
// while this thread drives get_request() until the connection reports
// EOF (DREQ_DETACH). Requests the target would normally answer get a
// minimal, fixed reply so the reply/notify paths run too. Every request that
// rr's DEBUG build requires an immediate answer to gets one, the way
// GdbServer::dispatch_debugger_request answers it: '?' with
// reply_get_stop_reason, 'p'/'g' with register values read from a zeroed
// x86-64 Registers/ExtraRegisters pair (rr's own GdbServer::get_reg path),
// and only resume/interrupt requests with notify_exit_code. Leaving one
// unanswered would trip rr's assert in the next get_request().
//
// rr exits on a malformed packet (parser_assert -> exit(2)) and on 'k', so
// this is an AFL file-input program (afl: true) with its own main(), not a
// libFuzzer harness: an exit ends one execution, it is not a finding. The
// same binary is the reproducer.
//
// State kept across inputs: none. Each input gets a new socket pair and a
// new GdbServerConnection.
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "ExtraRegisters.h"
#include "GdbServerConnection.h"
#include "Registers.h"
#include "ScopedFd.h"
#include "TargetDescription.h"
#include "launch_debugger.h"

using namespace rr;

namespace {

struct Writer {
  int fd;
  const uint8_t* data;
  size_t size;
};

void* writer_main(void* arg) {
  Writer* w = static_cast<Writer*>(arg);
  size_t off = 0;
  while (off < w->size) {
    ssize_t n = write(w->fd, w->data + off, w->size - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    off += n;
  }
  shutdown(w->fd, SHUT_WR);
  char buf[4096];
  while (true) {
    ssize_t n = read(w->fd, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
  }
  return nullptr;
}

// Mirrors GdbServer::get_reg (src/GdbServer.cc) on a zeroed x86-64 task.
// Takes the register number as an int: it comes from the packet and may be
// outside the enum, which rr's own code then receives exactly as here.
GdbServerRegisterValue get_reg(int which) {
  static const Registers regs(x86_64);
  static const ExtraRegisters extra_regs(x86_64);
  GdbServerRegisterValue reg;
  memset(&reg, 0, sizeof(reg));
  memcpy(&reg.name, &which, sizeof(which));
  reg.size = regs.read_register(&reg.value[0], GdbServerRegister(which),
                                &reg.defined);
  if (!reg.defined) {
    reg.size = extra_regs.read_register(&reg.value[0],
                                        GdbServerRegister(which), &reg.defined);
  }
  return reg;
}

// The x86-64 general-purpose register file (DREG_RAX..DREG_64_GS) for 'g'.
std::vector<GdbServerRegisterValue> get_regs() {
  std::vector<GdbServerRegisterValue> file;
  for (int r = DREG_RAX; r <= DREG_64_GS; ++r) {
    file.push_back(get_reg(r));
  }
  return file;
}

void answer(GdbServerConnection& dbg, const GdbRequest& req) {
  switch (req.type) {
    case DREQ_GET_REG:
    {
      // rr's parser stores any number the 'p' packet names; read it raw so
      // UBSan's enum check doesn't flag this harness for loading it.
      int regno;
      static_assert(sizeof(regno) == sizeof(req.reg().name), "enum size");
      memcpy(&regno, &req.reg().name, sizeof(regno));
      dbg.reply_get_reg(get_reg(regno));
    }
      break;
    case DREQ_GET_REGS:
      dbg.reply_get_regs(get_regs());
      break;
    case DREQ_GET_STOP_REASON:
      dbg.reply_get_stop_reason(ExtendedTaskId(), 0, {});
      break;
    case DREQ_GET_CURRENT_THREAD:
      dbg.reply_get_current_thread(ExtendedTaskId());
      break;
    case DREQ_GET_THREAD_LIST:
      dbg.reply_get_thread_list(std::vector<ExtendedTaskId>(1));
      break;
    case DREQ_GET_AUXV:
      dbg.reply_get_auxv(std::vector<uint8_t>(16, 0));
      break;
    case DREQ_GET_EXEC_FILE:
      dbg.reply_get_exec_file("/bin/true");
      break;
    case DREQ_GET_IS_THREAD_ALIVE:
      dbg.reply_get_is_thread_alive(true);
      break;
    case DREQ_GET_THREAD_EXTRA_INFO:
      dbg.reply_get_thread_extra_info("fuzz");
      break;
    case DREQ_SET_CONTINUE_THREAD:
    case DREQ_SET_QUERY_THREAD:
      dbg.reply_select_thread(true);
      break;
    case DREQ_GET_MEM:
    case DREQ_GET_MEM_BINARY:
      dbg.reply_get_mem(std::vector<uint8_t>(req.mem().len > 64 ? 64 : req.mem().len, 0x90));
      break;
    case DREQ_SET_MEM:
    case DREQ_SET_MEM_BINARY:
      dbg.reply_set_mem(true);
      break;
    case DREQ_SEARCH_MEM_BINARY:
      dbg.reply_search_mem_binary(false, remote_ptr<void>());
      break;
    case DREQ_GET_OFFSETS:
      dbg.reply_get_offsets();
      break;
    case DREQ_SET_REG:
      dbg.reply_set_reg(true);
      break;
    case DREQ_REMOVE_SW_BREAK:
    case DREQ_REMOVE_HW_BREAK:
    case DREQ_REMOVE_WR_WATCH:
    case DREQ_REMOVE_RD_WATCH:
    case DREQ_REMOVE_RDWR_WATCH:
    case DREQ_SET_SW_BREAK:
    case DREQ_SET_HW_BREAK:
    case DREQ_SET_WR_WATCH:
    case DREQ_SET_RD_WATCH:
    case DREQ_SET_RDWR_WATCH:
      dbg.reply_watchpoint_request(true);
      break;
    case DREQ_READ_SIGINFO:
      dbg.reply_read_siginfo(std::vector<uint8_t>(128, 0));
      break;
    case DREQ_WRITE_SIGINFO:
      dbg.reply_write_siginfo();
      break;
    case DREQ_RR_CMD:
      dbg.reply_rr_cmd("ok\n");
      break;
    case DREQ_QSYMBOL:
      dbg.qsymbols_finished();
      break;
    case DREQ_TLS:
      dbg.reply_tls_addr(false, remote_ptr<void>());
      break;
    case DREQ_FILE_SETFS:
      dbg.reply_setfs(0);
      break;
    case DREQ_FILE_OPEN:
      dbg.reply_open(-1, ENOENT);
      break;
    case DREQ_FILE_PREAD:
      dbg.reply_pread(nullptr, 0, EIO);
      break;
    case DREQ_FILE_CLOSE:
      dbg.reply_close(0);
      break;
    case DREQ_MEM_ALLOC:
      dbg.reply_mem_alloc(remote_ptr<void>(0x10000));
      break;
    case DREQ_MEM_FREE:
      dbg.reply_mem_free(true);
      break;
    case DREQ_SAVE_REGISTER_STATE:
      dbg.reply_save_register_state(true, 1);
      break;
    case DREQ_RESTORE_REGISTER_STATE:
      dbg.reply_restore_register_state(true);
      break;
    case DREQ_CONT:
    case DREQ_INTERRUPT:
      dbg.notify_exit_code(0);
      break;
    default:
      break;
  }
}

}  // namespace

static int fuzz_one(const uint8_t* data, size_t size) {
  int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd < 0) return 0;
  // Autobind to a unique abstract address.
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (bind(lfd, (struct sockaddr*)&addr, sizeof(sa_family_t)) < 0 ||
      listen(lfd, 1) < 0) {
    close(lfd);
    return 0;
  }
  socklen_t len = sizeof(addr);
  getsockname(lfd, (struct sockaddr*)&addr, &len);
  int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (cfd < 0 || connect(cfd, (struct sockaddr*)&addr, len) < 0) {
    if (cfd >= 0) close(cfd);
    close(lfd);
    return 0;
  }
  ScopedFd listen_fd(lfd);
  Writer w = { cfd, data, size };
  pthread_t thr;
  pthread_create(&thr, nullptr, writer_main, &w);
  {
    GdbServerConnection dbg(ThreadGroupUid(1, 1), DebuggerType::GDB,
                            GdbServerConnection::Features(),
                            TargetDescription(x86_64, nullptr));
    dbg.await_debugger(listen_fd);
    while (dbg.is_connection_alive()) {
      GdbRequest req = dbg.get_request();
      if (req.type == DREQ_DETACH) {
        break;
      }
      answer(dbg, req);
    }
  }  // closes rr's end; the writer's drain loop sees EOF
  pthread_join(thr, nullptr);
  close(cfd);
  return 0;
}

// File-input entry point: `fuzz_gdb_protocol <file>` (stdin when no file is
// given) runs that one input. Under afl-fuzz the file is the `@@` input.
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
  return fuzz_one(buf.data(), buf.size());
}
