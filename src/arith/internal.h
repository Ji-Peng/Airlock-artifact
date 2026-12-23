#ifndef ARITH_INTERNAL_H
#define ARITH_INTERNAL_H
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

#include "arith.h"

static inline uint16_t aq_add(uint16_t a, uint16_t b)
{
    return (uint16_t)(((uint32_t)a + b) % ARITH_Q);
}
static inline uint16_t aq_sub(uint16_t a, uint16_t b)
{
    return (uint16_t)(((uint32_t)a + ARITH_Q - b) % ARITH_Q);
}
static inline uint16_t aq_mul(uint16_t a, uint16_t b)
{
    return (uint16_t)(((uint32_t)a * b) % ARITH_Q);
}
void arith_pack(uint8_t *out, const uint16_t *in, size_t n);
int arith_unpack(uint16_t *out, const uint8_t *in, size_t n);
int arith_random_q(uint16_t *out, size_t n);
#endif
