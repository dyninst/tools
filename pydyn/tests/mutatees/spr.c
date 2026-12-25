/* #2534 (aarch64): rewrite with --no-liveness so every tramp saves all registers, including
 * fpcr/nzcv, and put `record(retval, 0x0040000000000007)` at answer's exit. Before #2534 the
 * system-register save moved SP under the fixed GPR slots, and emitCall's post-indexed pushes
 * overwrote the saved nzcv/fpcr. Exit 0 iff answer's value, what record() saw, the marker and
 * FPCR are all intact. */
#include <stdint.h>
#include <stdio.h>

#define MARKER 0x0040000000000007L
volatile long seen = -1, seen_marker = -1;
volatile long input = 41;

void record(long value, long marker) {
  seen = value;
  seen_marker = marker;
}

__attribute__((noinline)) long answer(long x) { return x * 3 + 1; }

int main(void) {
  uint64_t fpcr;
  __asm__ volatile("mrs %0, fpcr" : "=r"(fpcr));
  fpcr |= UINT64_C(3) << 22;  /* round toward zero: not the default */
  __asm__ volatile("msr fpcr, %0" : : "r"(fpcr));
  long r = answer(input);
  uint64_t after;
  __asm__ volatile("mrs %0, fpcr" : "=r"(after));
  printf("answer %ld seen %ld marker %#lx fpcr %#llx->%#llx\n", r, seen, seen_marker,
         (unsigned long long)fpcr, (unsigned long long)after);
  return r == 124 && seen == r && seen_marker == MARKER && after == fpcr ? 0 : 1;
}
