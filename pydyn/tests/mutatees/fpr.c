/* f's arguments arrive in xmm0-xmm2. A snippet at f's entry calls libclob's clob(), which zeroes
 * xmm0-xmm2, so the tramp must save the live xmm registers around the call.
 * Exit 0 iff f(1,2,3) == 17. */
#include <stdio.h>
__attribute__((noinline)) double f(double a, double b, double c) { return a + 2 * b + 4 * c; }
int main(void) {
  volatile double a = 1, b = 2, c = 3;
  double r = f(a, b, c);
  printf("f(1,2,3) = %g\n", r);
  return r == 17 ? 0 : 1;
}
