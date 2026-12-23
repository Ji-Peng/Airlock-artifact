#define GC_NEON_USE_SHA3 1
#define NEON_FN(name) name##_sha3
#define NEON_LINKAGE
#include "aes_impl.h"
#include "vec_impl.h"
#undef NEON_FN
#undef NEON_LINKAGE
#undef GC_NEON_USE_SHA3
