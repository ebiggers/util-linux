/*
 * No copyright is claimed.  This code is in the public domain; do with
 * it what you wish.
 */
#ifndef UTIL_LINUX_SHA256_H
#define UTIL_LINUX_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define UL_SHA256LENGTH		32

typedef struct {
	uint64_t len;		/* processed message length */
	uint32_t h[8];		/* hash state */
	uint8_t buf[64];	/* message block buffer */
} UL_SHA256_CTX;

extern void ul_SHA256Init(UL_SHA256_CTX *ctx);
extern void ul_SHA256Update(UL_SHA256_CTX *ctx, const void *data, size_t len);
extern void ul_SHA256Final(unsigned char hash_out[UL_SHA256LENGTH], UL_SHA256_CTX *ctx);
extern void ul_SHA256(unsigned char hash_out[UL_SHA256LENGTH], const unsigned char *str, size_t len);

#endif /* UTIL_LINUX_SHA256_H */
