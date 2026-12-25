// Crash stop (DESIGN.md §7.6): on a fatal signal, announce and SIGSTOP so the parent watchdog
// can attach gdb to this exact PID; it then sends SIGCONT and the default action runs.
#include "pydyn_core.h"

#include <csignal>
#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace pydyn {
namespace {
void on_fatal(int sig) {
  char buf[64];
  int n = snprintf(buf, sizeof buf, "pydyn-crash %d %d\n", static_cast<int>(getpid()), sig);
  if (n > 0) {
    ssize_t w = write(2, buf, static_cast<size_t>(n));
    (void)w;
  }
  signal(sig, SIG_DFL);  // the re-raise after SIGCONT takes the default action
  raise(SIGSTOP);
  raise(sig);
}
} // namespace

void install_crash_stop() {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_fatal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESETHAND | SA_NODEFER;
  for (int s : {SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE}) sigaction(s, &sa, nullptr);
}
} // namespace pydyn
