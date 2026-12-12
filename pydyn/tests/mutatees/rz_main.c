/* #2577 A, the low part (-mcmodel=large: it calls into the code at 8 GiB).
 * Exit 0 iff the instrumented leaf() agrees with the untouched leaf_ref(). */
#include <stdio.h>
int leaf(void);
int leaf_ref(void);
int main(void) {
  int a = leaf(), b = leaf_ref();
  printf("leaf %d ref %d\n", a, b);
  return a == b ? 0 : 1;
}
