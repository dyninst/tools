/* Writes xmm0-xmm2 in 4 instructions (3 xorps + ret) and calls nothing. */
void clob(void) {
  __asm__ volatile("xorps %%xmm0,%%xmm0\n\txorps %%xmm1,%%xmm1\n\txorps %%xmm2,%%xmm2" ::: "xmm0", "xmm1", "xmm2");
}

/* The same writes after ten nops. */
void clob2(void) {
  __asm__ volatile(".rept 10\n\tnop\n\t.endr\n\txorps %%xmm2,%%xmm2\n\txorps %%xmm0,%%xmm0\n\txorps %%xmm1,%%xmm1"
                   ::: "xmm0", "xmm1", "xmm2");
}
