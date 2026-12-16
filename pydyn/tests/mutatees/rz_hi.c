/* #2577 A, the high part. Linked at 8 GiB (sections .hitext/.hidata/.hibss, see build.sh):
 * far_iter is above 4 GiB and next to the code, so leaf()'s `mov far_iter(%rip)` is an ordinary
 * RIP-relative load. The 2.5 GiB .hibss array after it puts .dyninstInst more than 2 GiB away,
 * so the relocated load becomes modifyData case C (push %R; movabs; ...; pop %R).
 * leaf() is an -O0 leaf that keeps ret and i in the red zone, like test1_20's func2. */
#define HI_TEXT __attribute__((noinline, section(".hitext")))
__attribute__((section(".hidata"))) int far_iter = 10;
__attribute__((section(".hibss,\"aw\",@nobits#"))) char far_pad[2560UL << 20];

HI_TEXT int leaf(void) {
  int ret = 1, i;
  for (i = 0; i < far_iter; i++) ret = ret * 3 % 1000003;
  return ret;
}

HI_TEXT int leaf_ref(void) {
  int ret = 1, i;
  for (i = 0; i < far_iter; i++) ret = ret * 3 % 1000003;
  return ret;
}
