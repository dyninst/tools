#include <stdio.h>
int far_get(int x);
int main(void) {
  int v = far_get(1);
  printf("far_get(1) = %d\n", v);
  return v == 8 ? 0 : 1;
}
