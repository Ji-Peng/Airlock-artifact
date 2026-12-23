/* SPDX-License-Identifier: Apache-2.0 */
/* Internal encoding, CRC-32, and POSIX durability helpers for src/store.
 */

#ifndef TDEC_STORE_INTERNAL_H
#define TDEC_STORE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

uint32_t tdec_store_crc32(const uint8_t *data, size_t len);
void tdec_store_put_u16_le(uint8_t *p, uint16_t v);
void tdec_store_put_u32_le(uint8_t *p, uint32_t v);
void tdec_store_put_u64_le(uint8_t *p, uint64_t v);
uint16_t tdec_store_get_u16_le(const uint8_t *p);
uint32_t tdec_store_get_u32_le(const uint8_t *p);
uint64_t tdec_store_get_u64_le(const uint8_t *p);

int tdec_store_write_all(int fd, const uint8_t *buf, size_t len);
int tdec_store_read_all(int fd, uint8_t *buf, size_t len);
int tdec_store_fsync_dir(const char *dir);
int tdec_store_ensure_dir(const char *dir);

#endif /* TDEC_STORE_INTERNAL_H */
