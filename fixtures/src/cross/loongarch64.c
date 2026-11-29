/* loongarch64.c — the LoongArch64 sample for the lifter lane: a fixed-width (4-byte)
 * encoding with the shapes a lifter must tell apart — a prologue that stores the link
 * register, a call, a branch, a load/store pair, and a return. -nostdlib: no libc, so
 * every instruction in .text is the compiler's own. */
volatile int g = 3;

__attribute__((noinline)) int leaf(int i) { volatile int t = i & 3; return t + 1; }

__attribute__((noinline)) int loop(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += leaf(i);
    return s;
}

int _start(void) { return loop(g) & 0xff; }
