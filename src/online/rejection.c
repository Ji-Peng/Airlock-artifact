/* SPDX-License-Identifier: Apache-2.0 */
#define _DEFAULT_SOURCE
#include "rejection.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

struct tdec_rejection_seeds {
    pthread_mutex_t lock;
    size_t capacity, count, references;
    uint8_t seeds[][16];
};

tdec_rejection_seeds *tdec_rejection_seeds_new(size_t slots)
{
    if (!slots || slots > (SIZE_MAX - sizeof(tdec_rejection_seeds)) / 16)
        return NULL;
    tdec_rejection_seeds *h = calloc(1, sizeof(*h) + slots * 16);
    if (!h)
        return NULL;
    if (pthread_mutex_init(&h->lock, NULL)) {
        free(h);
        return NULL;
    }
    h->capacity = h->references = slots;
    return h;
}

void tdec_rejection_seeds_release(tdec_rejection_seeds *h)
{
    if (!h)
        return;
    pthread_mutex_lock(&h->lock);
    int last = --h->references == 0;
    pthread_mutex_unlock(&h->lock);
    if (last) {
        pthread_mutex_destroy(&h->lock);
        free(h);
    }
}

int tdec_rejection_seed_next(tdec_rejection_seeds *h, uint8_t seed[16],
                             int reuse_previous)
{
    if (!h || !seed)
        return -1;
    int rc = -1;
    pthread_mutex_lock(&h->lock);
    if (h->count == h->capacity || getentropy(seed, 16))
        goto out;
    if (reuse_previous) {
        if (!h->count)
            goto out;
        memcpy(seed, h->seeds[h->count - 1], 16);
    }
    for (size_t i = 0; i < h->count; i++)
        if (!memcmp(seed, h->seeds[i], 16))
            goto out;
    memcpy(h->seeds[h->count++], seed, 16);
    rc = 0;
out:
    if (rc)
        memset(seed, 0, 16);
    pthread_mutex_unlock(&h->lock);
    return rc;
}
