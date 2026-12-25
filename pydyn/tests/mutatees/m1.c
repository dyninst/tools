/* pydyn rewrite mutatee: three small functions; exit 0 iff the sum is right. */
#include <stdio.h>

__attribute__((noinline)) int foo(int x) { return x * 3 + 1; }
__attribute__((noinline)) int bar(int x) { return foo(x) + 2; }
__attribute__((noinline)) int baz(int x) { return bar(x) - 1; }

int main(void) {
  int s = 0;
  for (int i = 0; i < 3; i++) s += baz(i);
  printf("sum %d\n", s);
  return s == 15 ? 0 : 1;
}
