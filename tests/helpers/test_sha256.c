/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c.h"
#include "sha256.h"

struct sha256_vector {
	const char *name;
	const char *input;
	const char *expected;
};

/*
 * Standard SHA-256 test vectors (NIST CAVP SHA256ShortMsg.rsp for empty input;
 * FIPS 180-2 Appendix B.1/B.2 and NIST CSRC SHA256.pdf for 1-block and 2-block
 * messages) plus 64-byte block padding boundary inputs (55, 63, 64, 65 bytes).
 */
static const struct sha256_vector string_vectors[] = {
	{
		"empty",
		"",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	},
	{
		"abc",
		"abc",
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	},
	{
		"two-block-448bit",
		"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
	},
	{
		"len-55",
		"0123456789012345678901234567890123456789012345678901234",
		"f34d5a0f80c0cbf84c8c0b90218c22637abd199965249da736a20143c8c9c9d9"
	},
	{
		"len-63",
		"012345678901234567890123456789012345678901234567890123456789012",
		"074f6e9ac301d5d1b6df6f1dfb8c6f89c187ea945d352ce6a29279a9c630680b"
	},
	{
		"len-64",
		"0123456789012345678901234567890123456789012345678901234567890123",
		"9674d9e078535b7cec43284387a6ee39956188e735a85452b0050b55341cda56"
	},
	{
		"len-65",
		"01234567890123456789012345678901234567890123456789012345678901234",
		"52774b57c10e45040a61c14d35c1c8ebefe880082313aa0a21ebb077734cd067"
	},
};

static void check_digest(const char *name, const char *mode,
			 const unsigned char digest[UL_SHA256LENGTH],
			 const char *expected)
{
	char hex[UL_SHA256LENGTH * 2 + 1];
	size_t i;

	for (i = 0; i < UL_SHA256LENGTH; i++)
		snprintf(hex + i * 2, 3, "%02x", digest[i]);

	if (strcmp(hex, expected) != 0)
		errx(EXIT_FAILURE, "%s (%s): expected %s, got %s",
		     name, mode, expected, hex);
}

/*
 * Test one-shot and streaming SHA-256 on a single input.  The caller's ctx is
 * reused across calls without zeroing so ul_SHA256Init() is exercised on a
 * dirty context.
 */
static void test_vector(UL_SHA256_CTX *ctx, const char *name,
			const unsigned char *data, size_t len,
			const char *expected)
{
	static const size_t chunks[] = { 1, 7, 64, 73 };
	unsigned char digest[UL_SHA256LENGTH];
	size_t i;

	/* One-shot API */
	ul_SHA256(digest, data, len);
	check_digest(name, "one-shot", digest, expected);

	if (len == 0) {
		ul_SHA256(digest, NULL, 0);
		check_digest(name, "one-shot-null", digest, expected);
	}

	/* Single streaming update with surrounding zero-length updates */
	ul_SHA256Init(ctx);
	ul_SHA256Update(ctx, NULL, 0);
	ul_SHA256Update(ctx, data, len);
	ul_SHA256Update(ctx, data, 0);
	ul_SHA256Update(ctx, NULL, 0);
	ul_SHA256Final(digest, ctx);
	check_digest(name, "single-update", digest, expected);

	/* Fixed-size chunked streaming with mid-stream zero-length updates */
	for (i = 0; i < ARRAY_SIZE(chunks); i++) {
		char mode[32];
		size_t off = 0;

		ul_SHA256Init(ctx);
		ul_SHA256Update(ctx, NULL, 0);
		while (off < len) {
			size_t n = min(chunks[i], len - off);

			ul_SHA256Update(ctx, data + off, n);
			ul_SHA256Update(ctx, NULL, 0);
			off += n;
		}
		ul_SHA256Final(digest, ctx);

		snprintf(mode, sizeof(mode), "chunk-%zu", chunks[i]);
		check_digest(name, mode, digest, expected);
	}

	/*
	 * Partial block followed by a large update, exercising buffered-block
	 * completion followed directly by the multi-block loop.
	 */
	if (len > 5) {
		ul_SHA256Init(ctx);
		ul_SHA256Update(ctx, data, 5);
		ul_SHA256Update(ctx, NULL, 0);
		ul_SHA256Update(ctx, data + 5, len - 5);
		ul_SHA256Final(digest, ctx);
		check_digest(name, "partial-then-rest", digest, expected);
	}

	/* Unaligned input pointer */
	if (len > 0 && len <= 257) {
		unsigned char unaligned[258];

		memcpy(unaligned + 1, data, len);
		ul_SHA256(digest, unaligned + 1, len);
		check_digest(name, "unaligned-one-shot", digest, expected);

		ul_SHA256Init(ctx);
		ul_SHA256Update(ctx, unaligned + 1, len);
		ul_SHA256Final(digest, ctx);
		check_digest(name, "unaligned-streaming", digest, expected);
	}
}

/* FIPS 180-2 Appendix B.3 / RFC 6234 TEST3: 1,000,000 repetitions of 'a'. */
static void test_million_a(UL_SHA256_CTX *ctx)
{
	static const char expected[] =
		"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
	unsigned char buf[1000];
	unsigned char digest[UL_SHA256LENGTH];
	size_t rem;

	memset(buf, 'a', sizeof(buf));

	ul_SHA256Init(ctx);
	for (rem = 1000000; rem > 0; rem -= sizeof(buf))
		ul_SHA256Update(ctx, buf, sizeof(buf));
	ul_SHA256Final(digest, ctx);
	check_digest("million-a", "chunk-1000", digest, expected);

	/* Misaligned multi-block streaming across varying block remainders */
	ul_SHA256Init(ctx);
	ul_SHA256Update(ctx, buf, 7);
	ul_SHA256Update(ctx, NULL, 0);
	rem = 1000000 - 7;
	while (rem > 0) {
		size_t n = min((size_t) 999, rem);

		ul_SHA256Update(ctx, buf, n);
		rem -= n;
	}
	ul_SHA256Final(digest, ctx);
	check_digest("million-a", "chunk-7-then-999", digest, expected);
}

int main(int argc, char *argv[])
{
	UL_SHA256_CTX ctx;
	unsigned char binary[257];
	size_t i;

	if (argc > 1)
		errx(EXIT_FAILURE, "unexpected argument: %s", argv[1]);

	for (i = 0; i < ARRAY_SIZE(string_vectors); i++)
		test_vector(&ctx, string_vectors[i].name,
			    (const unsigned char *) string_vectors[i].input,
			    strlen(string_vectors[i].input),
			    string_vectors[i].expected);

	/*
	 * All 256 byte values (0x00..0xff), exercising NUL/newline bytes,
	 * high-bit bytes (>= 0x80), and multi-block updates (>= 4 blocks).
	 */
	for (i = 0; i < 256; i++)
		binary[i] = (unsigned char) i;
	binary[256] = 0x00;

	test_vector(&ctx, "binary-256", binary, 256,
		    "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880");
	test_vector(&ctx, "binary-257", binary, 257,
		    "54acfbfedc4d8da40f76f275e1a98f10af8ef1fb9fb39e5a67a00aabcbe6597c");

	test_million_a(&ctx);

	printf("OK\n");
	return EXIT_SUCCESS;
}
