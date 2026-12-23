/* SPDX-License-Identifier: Apache-2.0 */
#ifndef TDEC_REJECTION_H
#define TDEC_REJECTION_H

#include <stddef.h>
#include <stdint.h>

typedef struct tdec_rejection_seeds tdec_rejection_seeds;
/* One shared history per instance, with one reference per verifier slot.
 */
tdec_rejection_seeds *tdec_rejection_seeds_new(size_t slots);
void tdec_rejection_seeds_release(tdec_rejection_seeds *history);
/* Call only after the full commitment and context have been received and
 * checked. Draw a uniform OS seed; reject a duplicate or exhausted
 * history. reuse_previous is a negative-test fault, checked by the same
 * guard. */
int tdec_rejection_seed_next(tdec_rejection_seeds *history,
                             uint8_t seed[16], int reuse_previous);
#endif
