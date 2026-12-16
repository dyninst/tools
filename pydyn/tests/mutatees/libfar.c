/* #2577 B: a small library whose 2.5 GiB .bss puts .dyninstInst (placed after .bss) more than
 * 2 GiB away from .data, so relocated RIP-relative accesses to far_counter become "far". */
char far_big[2560UL * 1024 * 1024];
int far_counter = 7;

__attribute__((noinline)) int far_get(int x) { return far_counter + x + far_big[x]; }
