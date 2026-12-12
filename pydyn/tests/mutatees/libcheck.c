/* Callees for pydyn rewrite snippets. check() verifies the #2596-style argument pattern
 * check(id, id+0x100, id+0x200, id+0x300); a mismatch makes the process exit 3 at the end. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int bad, calls;

void check(long a, long b, long c, long d) {
  calls++;
  if (b != a + 0x100 || c != a + 0x200 || d != a + 0x300) {
    fprintf(stderr, "check: bad args %#lx %#lx %#lx %#lx\n", a, b, c, d);
    bad = 1;
  }
}

void check8(long a, long b, long c, long d, long e, long f, long g, long h) {
  calls++;
  if (b != a + 1 || c != a + 2 || d != a + 3 || e != a + 4 || f != a + 5 || g != a + 6 || h != a + 7) {
    fprintf(stderr, "check8: bad args %ld %ld %ld %ld %ld %ld %ld %ld\n", a, b, c, d, e, f, g, h);
    bad = 1;
  }
}

void logmsg(const char *s) {
  calls++;
  if (!s || strlen(s) > 4096) { fprintf(stderr, "logmsg: bad string\n"); bad = 1; return; }
  fprintf(stderr, "log: %s\n", s);
}

__attribute__((destructor)) static void fin(void) {
  fprintf(stderr, "libcheck: %d calls, %s\n", calls, bad ? "BAD" : "ok");
  if (bad) _exit(3);
}
