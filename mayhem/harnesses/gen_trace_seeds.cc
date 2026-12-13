// Write small, well-formed rr trace directories (seeds for fuzz-trace-dump and
// the fixture test.sh dumps).
//
// `rr record` needs ptrace and perf counters, which the build container lacks,
// so the trace files are written the way TraceWriter writes them: the
// `version` file is TRACE_VERSION + '\n' + a packed capnp Header, and the
// events / data / mmaps / tasks substreams are packed capnp messages (raw
// bytes for `data`) written through rr's own CompressedWriter (block header +
// brotli).
//
// Usage: gen_trace_seeds <out-dir> <variant> [<seed-file>]
//   variant: empty  - header only, every substream empty
//            x86_64 - task events, syscall/signal/sched/flush frames,
//                     mmaps, raw data records, a syscallbuf flush
//            aarch64 - an aarch64 trace with a syscall and exit frame
// Writes <out-dir>/{version,events,data,mmaps,tasks}; with <seed-file>, also
// packs them into one fuzz-trace-dump input (u32le length + bytes for
// version, events, data and mmaps, then tasks to the end of the file).
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <capnp/message.h>
#include <capnp/serialize-packed.h>
#include <kj/io.h>

#include <functional>
#include <string>
#include <vector>

#include "CompressedWriter.h"
#include "TraceStream.h"
#include "preload/preload_interface.h"
#include "rr_trace.capnp.h"
#include "util.h"

// TRACE_VERSION is private to src/TraceStream.cc; build.sh reads it from
// there and passes it as -DRR_TRACE_VERSION.
#ifndef RR_TRACE_VERSION
#error "build with -DRR_TRACE_VERSION=<TRACE_VERSION from src/TraceStream.cc>"
#endif

using namespace rr;
using capnp::Data;
using capnp::MallocMessageBuilder;

namespace {

class Out : public kj::OutputStream {
public:
  explicit Out(CompressedWriter& w) : w(w) {}
  void write(const void* buf, size_t size) override { w.write(buf, size); }
  CompressedWriter& w;
};

Data::Reader bytes(const std::string& s) {
  return Data::Reader(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

void put(CompressedWriter& w, MallocMessageBuilder& msg) {
  Out o(w);
  capnp::writePackedMessage(o, msg);
}

void write_version(const std::string& dir, trace::Arch arch) {
  MallocMessageBuilder msg;
  auto h = msg.initRoot<trace::Header>();
  uint8_t uuid[16];
  for (int i = 0; i < 16; ++i) uuid[i] = 0x10 + i;
  h.setUuid(Data::Reader(uuid, sizeof(uuid)));
  h.setBindToCpu(-1);
  h.setTicksSemantics(trace::TicksSemantics::RETIRED_CONDITIONAL_BRANCHES);
  h.setSyscallbufProtocolVersion(SYSCALLBUF_PROTOCOL_VERSION);
  h.setNativeArch(arch);
  h.setSyscallbufHdrSize(sizeof(syscallbuf_hdr));
  h.setChaosMode(trace::ChaosMode::KNOWN_FALSE);
  if (arch != trace::Arch::AARCH64) {
    // A recorded x86 trace always carries the recording CPU's CPUID leaves.
    CPUIDRecord recs[3] = {
      { 0, UINT32_MAX, { 0xd, 0x756e6547, 0x6c65746e, 0x49656e69 } },  // GenuineIntel
      { 1, UINT32_MAX, { 0x000906ea, 0x00100800, 0x7ffafbbf, 0xbfebfbff } },
      { 0xd, 0, { 0x7, 0x340, 0x340, 0 } },  // XSAVE: x87|SSE|AVX, 832 bytes
    };
    auto x86 = h.initX86();
    x86.setCpuidRecords(Data::Reader(reinterpret_cast<const uint8_t*>(recs), sizeof(recs)));
    x86.setXcr0(7);
  }
  auto u = h.initUname();
  u.setSysname(bytes("Linux"));
  u.setNodename(bytes("fuzz"));
  u.setRelease(bytes("6.1.0"));
  u.setMachine(bytes(arch == trace::Arch::AARCH64 ? "aarch64" : "x86_64"));
  std::string path = dir + "/version";
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) { perror(path.c_str()); _exit(1); }
  std::string v = std::to_string(RR_TRACE_VERSION) + "\n";
  if (write(fd, v.data(), v.size()) != (ssize_t)v.size()) _exit(1);
  capnp::writePackedMessageToFd(fd, msg);
  close(fd);
}

struct Writers {
  CompressedWriter events, data, mmaps, tasks;
  explicit Writers(const std::string& d)
      : events(d + "/events", 1024 * 1024, 1), data(d + "/data", 1024 * 1024, 1),
        mmaps(d + "/mmaps", 64 * 1024, 1), tasks(d + "/tasks", 64 * 1024, 1) {}
  void close() { events.close(); data.close(); mmaps.close(); tasks.close(); }
};

// One frame. `regs` is the raw register file for `arch` (zeroed, with a few
// recognisable values); `writes` are the raw-data records of this frame.
struct MemW { uint64_t addr; std::string bytes; bool hole = false; };

void frame(Writers& w, int32_t tid, int64_t ticks, trace::Arch arch,
           size_t regs_size, const std::vector<MemW>& writes,
           const std::function<void(trace::Frame::Event::Builder)>& ev) {
  // A record with `hole` gets a 2-byte hole at offset 2, as rr records for
  // partially-written buffers; hole bytes are not stored in `data`.
  for (size_t i = 0; i < writes.size(); ++i) {
    const std::string& b = writes[i].bytes;
    if (writes[i].hole) {
      w.data.write(b.data(), 2);
      w.data.write(b.data() + 4, b.size() - 4);
    } else {
      w.data.write(b.data(), b.size());
    }
  }
  MallocMessageBuilder msg;
  auto f = msg.initRoot<trace::Frame>();
  f.setTid(tid);
  f.setTicks(ticks);
  f.setMonotonicSec(1.5 + ticks);
  f.setArch(arch);
  auto mw = f.initMemWrites(writes.size());
  for (size_t i = 0; i < writes.size(); ++i) {
    mw[i].setTid(tid);
    mw[i].setAddr(writes[i].addr);
    mw[i].setSize(writes[i].bytes.size());
    if (writes[i].hole) {
      auto holes = mw[i].initHoles(1);
      holes[0].setOffset(2);
      holes[0].setSize(2);
    }
  }
  std::vector<uint64_t> regs(regs_size / 8, 0);
  for (size_t i = 0; i < regs.size(); ++i) regs[i] = 0x1000 + i;
  f.initRegisters().setRaw(
      Data::Reader(reinterpret_cast<const uint8_t*>(regs.data()), regs_size));
  ev(f.initEvent());
  put(w.events, msg);
}

void mmap_rec(Writers& w, int64_t time, uint64_t start, uint64_t end,
              const char* name, int prot, int flags, int source) {
  MallocMessageBuilder msg;
  auto m = msg.initRoot<trace::MMap>();
  m.setFrameTime(time);
  m.setStart(start);
  m.setEnd(end);
  m.setFsname(bytes(name));
  m.setDevice(0x803);
  m.setInode(4242);
  m.setProt(prot);
  m.setFlags(flags);
  m.setFileOffsetBytes(0);
  m.setStatMode(0100755);
  m.setStatSize(end - start);
  auto s = m.initSource();
  if (source == 0) s.setZero();
  else if (source == 1) s.setTrace();
  else s.initFile().setBackingFileName(bytes("mmap_clone_7_hello"));
  if (source == 2) {
    auto fds = m.initExtraFds(1);
    fds[0].setTid(100);
    fds[0].setFd(3);
  }
  put(w.mmaps, msg);
}

void gen_x86_64(const std::string& dir) {
  write_version(dir, trace::Arch::X8664);
  Writers w(dir);
  const auto A = trace::Arch::X8664;
  const size_t R = 27 * 8;  // x86-64 user_regs_struct

  {  // tasks: exec of the initial task, a clone, an exit, a detach
    MallocMessageBuilder m1;
    auto t = m1.initRoot<trace::TaskEvent>();
    t.setFrameTime(1);
    t.setTid(100);
    auto e = t.initExec();
    e.setFileName(bytes("/usr/bin/hello"));
    auto cl = e.initCmdLine(2);
    cl.set(0, bytes("hello"));
    cl.set(1, bytes("--world"));
    e.setExeBase(0x555555554000);
    e.setInterpBase(0x7ffff7fc3000);
    e.setInterpName(bytes("/lib64/ld-linux-x86-64.so.2"));
    put(w.tasks, m1);
    MallocMessageBuilder m2;
    auto c = m2.initRoot<trace::TaskEvent>();
    c.setFrameTime(3);
    c.setTid(101);
    auto cg = c.initClone();
    cg.setParentTid(100);
    cg.setFlags(0x3d0f00);
    cg.setOwnNsTid(101);
    put(w.tasks, m2);
    MallocMessageBuilder m3;
    auto x = m3.initRoot<trace::TaskEvent>();
    x.setFrameTime(6);
    x.setTid(101);
    x.initExit().setExitStatus(0);
    put(w.tasks, m3);
    MallocMessageBuilder m4;
    auto d = m4.initRoot<trace::TaskEvent>();
    d.setFrameTime(7);
    d.setTid(100);
    d.initDetach().setNone();
    put(w.tasks, m4);
  }

  // 1: execve exiting, with two mmaps and a raw data record
  frame(w, 100, 0, A, R, {{0x7ffe0000, std::string("\x01\x02\x03\x04\x05\x06\x07\x08", 8), true}},
        [](trace::Frame::Event::Builder e) {
          auto s = e.initSyscall();
          s.setArch(trace::Arch::X8664);
          s.setNumber(59);
          s.setState(trace::SyscallState::EXITING);
          s.initExtra().initExecFdsToClose(2).set(0, 3);
        });
  mmap_rec(w, 1, 0x555555554000, 0x555555555000, "/usr/bin/hello",
           PROT_READ | PROT_EXEC, MAP_PRIVATE, 2);
  mmap_rec(w, 1, 0x7ffff7ff9000, 0x7ffff7ffd000, "", PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS, 0);
  // 2: openat exiting with an opened fd
  frame(w, 100, 10, A, R, {}, [](trace::Frame::Event::Builder e) {
    auto s = e.initSyscall();
    s.setArch(trace::Arch::X8664);
    s.setNumber(257);
    s.setState(trace::SyscallState::EXITING);
    auto fds = s.initExtra().initOpenedFds(1);
    fds[0].setFd(3);
    fds[0].setPath(bytes("/etc/hosts"));
    fds[0].setDevice(0x803);
    fds[0].setInode(77);
  });
  // 3: syscallbuf flush: raw data is a syscallbuf_hdr + one write() record
  {
    syscallbuf_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    syscallbuf_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.ret = 5;
    rec.syscallno = 1;
    rec.size = sizeof(rec) + 8;
    hdr.num_rec_bytes = (rec.size + 7) & ~7u;
    std::string buf(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    buf.append(reinterpret_cast<char*>(&rec), sizeof(rec));
    buf.append("abcdefgh", 8);
    buf.resize(sizeof(hdr) + hdr.num_rec_bytes, '\0');
    mprotect_record mp;
    memset(&mp, 0, sizeof(mp));
    mp.start = 0x7ffff7ff9000;
    mp.size = 0x1000;
    mp.prot = PROT_READ;
    std::string mps(reinterpret_cast<char*>(&mp), sizeof(mp));
    frame(w, 100, 20, A, R, {{0x7ffff7ff9000, buf}, {0x7ffff7ff8000, std::string(4, 'x')}},
          [mps](trace::Frame::Event::Builder e) {
            e.initSyscallbufFlush().setMprotectRecords(bytes(mps));
          });
  }
  // 4: connect exiting with socket addresses
  frame(w, 101, 25, A, R, {}, [](trace::Frame::Event::Builder e) {
    auto s = e.initSyscall();
    s.setArch(trace::Arch::X8664);
    s.setNumber(42);
    s.setState(trace::SyscallState::EXITING);
    auto sa = s.initExtra().initSocketAddrs();
    uint8_t in4[128] = { 2, 0, 0x1f, 0x90, 127, 0, 0, 1 };  // sockaddr_storage
    sa.setLocalAddr(Data::Reader(in4, sizeof(in4)));
    sa.setRemoteAddr(Data::Reader(in4, sizeof(in4)));
  });
  // 5: SIGSEGV signal + delivery, sched, madvise
  frame(w, 101, 30, A, R, {}, [](trace::Frame::Event::Builder e) {
    auto s = e.initSignal();
    s.setSiginfoArch(trace::Arch::X8664);
    uint8_t si[128] = { SIGSEGV, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0 };
    s.setSiginfo(Data::Reader(si, sizeof(si)));
    s.setDeterministic(true);
    s.setDisposition(trace::SignalDisposition::FATAL);
  });
  frame(w, 101, 31, A, R, {}, [](trace::Frame::Event::Builder e) { e.setSched(); });
  frame(w, 101, 32, A, R, {}, [](trace::Frame::Event::Builder e) { e.setExit(); });
  frame(w, 100, 40, A, R, {}, [](trace::Frame::Event::Builder e) {
    auto s = e.initSyscall();
    s.setArch(trace::Arch::X8664);
    s.setNumber(28);
    s.setState(trace::SyscallState::EXITING);
    auto r = s.initExtra().initMadviseRanges(1);
    r[0].setStart(0x7ffff7ff9000);
    r[0].setEnd(0x7ffff7ffa000);
  });
  frame(w, 100, 41, A, R, {}, [](trace::Frame::Event::Builder e) { e.setPatchSyscall(); });
  frame(w, 100, 42, A, R, {}, [](trace::Frame::Event::Builder e) {
    auto s = e.initSyscall();
    s.setArch(trace::Arch::X86);
    s.setNumber(4);
    s.setState(trace::SyscallState::ENTERING);
    s.initExtra().setWriteOffset(16);
  });
  frame(w, 100, 43, A, R, {}, [](trace::Frame::Event::Builder e) { e.setExit(); });
  w.close();
}

void gen_aarch64(const std::string& dir) {
  write_version(dir, trace::Arch::AARCH64);
  Writers w(dir);
  const auto A = trace::Arch::AARCH64;
  const size_t R = 34 * 8;  // user_pt_regs: x0-x30, sp, pc, pstate
  frame(w, 200, 0, A, R, {{0xfffff000, std::string("hello\n\0\0", 8), true}},
        [](trace::Frame::Event::Builder e) {
          auto s = e.initSyscall();
          s.setArch(trace::Arch::AARCH64);
          s.setNumber(64);
          s.setState(trace::SyscallState::EXITING);
        });
  mmap_rec(w, 1, 0xaaaaaaaa0000, 0xaaaaaaaa1000, "/usr/bin/hello",
           PROT_READ | PROT_EXEC, MAP_PRIVATE, 1);
  frame(w, 200, 5, A, R, {}, [](trace::Frame::Event::Builder e) { e.setExit(); });
  w.close();
}

void gen_empty(const std::string& dir) {
  write_version(dir, trace::Arch::X8664);
  Writers w(dir);
  w.close();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 3 && argc != 4) {
    fprintf(stderr, "usage: %s <out-dir> empty|x86_64|aarch64 [<seed-file>]\n", argv[0]);
    return 2;
  }
  std::string dir = argv[1], v = argv[2];
  mkdir(dir.c_str(), 0755);
  if (v == "empty") gen_empty(dir);
  else if (v == "x86_64") gen_x86_64(dir);
  else if (v == "aarch64") gen_aarch64(dir);
  else { fprintf(stderr, "unknown variant %s\n", v.c_str()); return 2; }
  if (argc == 4) {
    FILE* out = fopen(argv[3], "wb");
    if (!out) { perror(argv[3]); return 1; }
    static const char* const files[] = { "version", "events", "data", "mmaps", "tasks" };
    for (int i = 0; i < 5; ++i) {
      std::string path = dir + "/" + files[i];
      FILE* in = fopen(path.c_str(), "rb");
      if (!in) { perror(path.c_str()); return 1; }
      std::string content;
      char b[4096];
      size_t n;
      while ((n = fread(b, 1, sizeof(b), in)) > 0) content.append(b, n);
      fclose(in);
      if (i < 4) {
        uint32_t len = content.size();
        uint8_t le[4] = { (uint8_t)len, (uint8_t)(len >> 8), (uint8_t)(len >> 16), (uint8_t)(len >> 24) };
        fwrite(le, 1, 4, out);
      }
      fwrite(content.data(), 1, content.size(), out);
    }
    fclose(out);
  }
  return 0;
}
