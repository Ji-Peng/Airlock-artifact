#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "gc.h"
#if defined(__x86_64__)
#    include <immintrin.h>
#endif
static volatile uint64_t sink;
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC_RAW, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}
static int cmp(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static double med(double *v)
{
    qsort(v, 11, sizeof(*v), cmp);
    return v[5];
}
#if defined(__x86_64__)
__attribute__((target("avx512f,vaes"))) static double aes_probe(
    int independent)
{
    __m512i x[8], key = _mm512_set1_epi64(19);
    for (int i = 0; i < 8; i++)
        x[i] = _mm512_set1_epi64(i + 1);
    double t = now();
    if (independent)
        for (unsigned j = 0; j < 1000000; j++) {
            x[0] = _mm512_aesenc_epi128(x[0], key);
            x[1] = _mm512_aesenc_epi128(x[1], key);
            x[2] = _mm512_aesenc_epi128(x[2], key);
            x[3] = _mm512_aesenc_epi128(x[3], key);
            x[4] = _mm512_aesenc_epi128(x[4], key);
            x[5] = _mm512_aesenc_epi128(x[5], key);
            x[6] = _mm512_aesenc_epi128(x[6], key);
            x[7] = _mm512_aesenc_epi128(x[7], key);
        }
    else
        for (unsigned j = 0; j < 8000000; j++)
            x[0] = _mm512_aesenc_epi128(x[0], key);
    double elapsed = now() - t;
    uint64_t v[8];
    for (int i = 0; i < 8; i++) {
        _mm512_storeu_si512(v, x[i]);
        sink ^= v[0];
    }
    return elapsed / 8000000;
}
#endif
int main(void)
{
#if defined(__x86_64__)
    if (gc_backend_available(GC_VAES512)) {
        double a[11], b[11];
        for (unsigned i = 0; i < 11; i++) {
            a[i] = aes_probe(1);
            b[i] = aes_probe(0);
        }
        printf(
            "VAES512 independent round ns: %.4f\nVAES512 dependent round "
            "ns: %.4f\n",
            med(a), med(b));
    }
#endif
    gc_backend backend = gc_backend_available(GC_VAES512) ? GC_VAES512
                         : gc_backend_available(GC_AVX2)  ? GC_AVX2
                         : gc_backend_available(GC_NEON)  ? GC_NEON
                                                          : GC_REF;
    size_t sizes[] = {1600, 27200, 1048576};
    for (unsigned j = 0; j < 3; j++) {
        size_t n = sizes[j];
        gc_block *a = malloc(n * sizeof(*a)), *b = malloc(n * sizeof(*b)),
                 *c = malloc(n * sizeof(*c));
        if (!a || !b || !c)
            return 1;
        memset(a, 0x37, n * sizeof(*a));
        memset(b, 0x91, n * sizeof(*b));
        double v[11];
        for (unsigned r = 0; r < 11; r++) {
            double t = now();
            for (unsigned k = 0; k < 128; k++)
                gc_xor_layer(backend, n, c, a, b);
            v[r] = (now() - t) / (128 * n);
            sink ^= c[r].lo;
        }
        double ns = med(v);
        printf(
            "XOR %zu labels: %.4f ns/label, %.3f GB/s logical "
            "read+write\n",
            n, ns, 48 / ns);
        free(a);
        free(b);
        free(c);
    }
    return 0;
}
