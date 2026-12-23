#ifndef CONV_INTERNAL_H
#define CONV_INTERNAL_H
#include <stddef.h>
#include <stdint.h>

#include "conv.h"
#include "gf.h"

#define CONV_Q 3329u

/* One wire. Prover: t = MAC, b = bit. Verifier: t = key, b unused. */
typedef struct {
    gc_block t;
    uint8_t b;
} cw;
/* A wire or a public constant. */
enum { TV_ZERO = 0, TV_ONE = 1, TV_WIRE = 2 };
typedef struct {
    cw w;
    uint8_t kind;
} tv;

enum { CE_COUNT, CE_BITS, CE_PROVE, CE_VERIFY };

/* Stream of independent 128-bit check coefficients (AES-128-CTR). */
typedef struct chi_stream chi_stream;
chi_stream *chi_new(const uint8_t seed[16], uint64_t domain);
gc_block chi_next(chi_stream *);
void chi_free(chi_stream *);
/* Uniform values in [0, m) for a power-of-two m. */
int conv_coefficients(const uint8_t seed[16], unsigned m, uint16_t *out,
                      size_t count);

typedef struct {
    int mode;
    gc_block delta;
    /* Fresh bit of AND gate g at index g; one correction bit per gate. */
    const prep_bit *fresh;
    uint64_t cap, ands;
    uint8_t *corr;
    chi_stream *chi;
    gf_wide acc0, acc1;
    int overflow;
#ifdef CONV_TEST_HOOKS
    /* Test-only adversarial prover: force the final layer to forge_y,
     * force the next AND output to force_bit, complement gate flip_gate
     * (UINT64_MAX for none). */
    int forge;
    uint16_t forge_y;
    int force;
    uint8_t force_bit;
    uint64_t flip_gate;
#endif
} ce;

void ce_init(ce *, int mode, gc_block delta, const prep_bit *fresh,
             uint64_t cap, uint8_t *corr, chi_stream *chi);

typedef struct acc_ctx acc_ctx;
/* Reusable generator state for circuits over n values with coefficients
 * in [0, m). */
acc_ctx *acc_new(size_t n, unsigned m);
void acc_free(acc_ctx *);
/* Emits Acc for one repetition: inputs x (12 n wires), mask r (12 wires),
 * coefficients coef (n entries); writes 12 output wires. 0 on error. */
int acc_build(acc_ctx *, ce *, const uint16_t *coef, const cw *x,
              const cw *r, cw out[CONV_BITS]);
/* Rigorous upper bound on the AND gates of acc_build for any
 * coefficients. */
uint64_t acc_and_bound(size_t n, unsigned m);

/* Canonical-flag constraint x11 x10 (x9 or x8 (x7 or ... or x0)) as a
 * homogeneous degree-12 polynomial in the IT-MAC variable. */
void flag_poly(const cw x[CONV_BITS], gc_block coef[CONV_DEGREE + 1]);
gc_block flag_eval(const cw k[CONV_BITS],
                   const gc_block dpow[CONV_DEGREE + 1]);
#endif
