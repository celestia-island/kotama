/*
 * A Mach-O sample whose point is LC_FUNCTION_STARTS. `leaf` is static: a link that
 * discards local symbols drops it from the symbol table while the loader's list of
 * function starts still names it. Nothing here needs a libc, so the link is bare.
 */
int sink;
__attribute__((noinline)) static int leaf(int a) { return a * 3 + sink; }
__attribute__((noinline)) int add3(int a, int b, int c) { return a + b + c + leaf(a); }
__attribute__((noinline)) int mul2(int a, int b) { return a * b - leaf(b); }
int main(void) { return add3(1, 2, 3) + mul2(4, 5); }
