/*
 * compare file contents
 *
 * The goal is to minimize amount of data we need to read from the files and be
 * ready to compare large set of files, it means reuse the previous data if
 * possible. It never reads entire file if not necessary.
 *
 * The other goal is to minimize number of open files (imagine "hardlink /"),
 * the code can open only two files and reopen the file next time if
 * necessary.
 *
 * This code supports multiple comparison methods. The very basic step which is
 * generic for all methods is to read and compare an "intro" (a few bytes from
 * the beginning of the file). This intro buffer is always cached in 'struct
 * ul_fileeq_data', this intro buffer is addressed as block=0. This primitive
 * thing can reduce a lot ...
 *
 * The next steps depend on selected method:
 *
 *  * memcmp method: always read data to userspace, nothing is cached, directly
 *  compare file contents; fast for small sets of small files.
 *
 *  * sha256 method: read data blocks in chunks, compute SHA-256 digests in
 *  userspace, and cache only the digests. Fast for large sets of (large) files.
 *
 *
 * No copyright is claimed.  This code is in the public domain; do with
 * it what you wish.
 *
 * Written by Karel Zak <kzak@redhat.com> [October 2021]
 */

#include <inttypes.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

#include "c.h"
#include "all-io.h"
#include "fileeq.h"
#include "sha256.h"
#include "debug.h"

#define UL_FILEEQ_HASH_BUFSIZ	(64 * 1024)

static UL_DEBUG_DEFINE_MASK(ulfileeq);
UL_DEBUG_DEFINE_MASKNAMES(ulfileeq) = UL_DEBUG_EMPTY_MASKNAMES;

#define ULFILEEQ_DEBUG_INIT	(1 << 1)
#define ULFILEEQ_DEBUG_DATA	(1 << 3)
#define ULFILEEQ_DEBUG_EQ	(1 << 4)

#define DBG(m, x)		__UL_DBG(ulfileeq, ULFILEEQ_DEBUG_, m, x)
#define DBG_OBJ(m, h, x)	__UL_DBG_OBJ(ulfileeq, ULFILEEQ_DEBUG_, m, h, x)
#define ON_DBG(m, x)		__UL_DBG_CALL(ulfileeq, ULFILEEQ_DEBUG_, m, x)

static void ul_fileeq_init_debug(void)
{
	if (ulfileeq_debug_mask)
		return;
	__UL_INIT_DEBUG_FROM_ENV(ulfileeq, ULFILEEQ_DEBUG_, 0, ULFILEEQ_DEBUG);
}

enum {
	UL_FILEEQ_MEMCMP,
	UL_FILEEQ_SHA256
};

struct ul_fileeq_method {
	const char *name;	/* name used by applications */
	int id;
};

static const struct ul_fileeq_method ul_eq_methods[] = {
	[UL_FILEEQ_MEMCMP] = {
		.id = UL_FILEEQ_MEMCMP, .name = "memcmp"
	},
	[UL_FILEEQ_SHA256] = {
		.id = UL_FILEEQ_SHA256, .name = "sha256"
	}
};

int ul_fileeq_init(struct ul_fileeq *eq, const char *method)
{
	size_t i;

	ul_fileeq_init_debug();
	DBG_OBJ(EQ, eq, ul_debug("init [%s]", method));

	memset(eq, 0, sizeof(*eq));

	for (i = 0; i < ARRAY_SIZE(ul_eq_methods); i++) {
		const struct ul_fileeq_method *m = &ul_eq_methods[i];

		if (strcmp(m->name, method) == 0) {
			eq->method = m;
			break;
		}
	}

	if (!eq->method)
		return -1;
	return 0;
}

static void reset_fileeq_bufs(struct ul_fileeq *eq)
{
	free(eq->buf_a);
	free(eq->buf_b);
	eq->buf_last = eq->buf_a = eq->buf_b = NULL;
}

void ul_fileeq_deinit(struct ul_fileeq *eq)
{
	if (!eq)
		return;

	DBG_OBJ(EQ, eq, ul_debug("deinit"));
	free(eq->buf_hash);
	eq->buf_hash = NULL;
	reset_fileeq_bufs(eq);
}

void ul_fileeq_data_close_file(struct ul_fileeq_data *data)
{
	assert(data);

	if (data->fd >= 0) {
		DBG_OBJ(DATA, data, ul_debug("close"));
		close(data->fd);
	}
	data->fd = -1;
}

void ul_fileeq_data_init(struct ul_fileeq_data *data)
{
	DBG_OBJ(DATA, data, ul_debug("init"));
	memset(data, 0, sizeof(*data));
	data->fd = -1;
}

void ul_fileeq_data_deinit(struct ul_fileeq_data *data)
{
	assert(data);

	DBG_OBJ(DATA, data, ul_debug("deinit"));
	free(data->blocks);
	data->blocks = NULL;
	data->nblocks = 0;
	data->is_eof = 0;
	data->name = NULL;

	ul_fileeq_data_close_file(data);
}

int ul_fileeq_data_associated(struct ul_fileeq_data *data)
{
	return data->name != NULL;
}

void ul_fileeq_data_set_file(struct ul_fileeq_data *data, const char *name)
{
	assert(data);
	assert(name);

	DBG_OBJ(DATA, data, ul_debug("set file: %s", name));
	ul_fileeq_data_init(data);
	data->name = name;
}

void ul_fileeq_set_size(struct ul_fileeq *eq, int64_t st_size,
			size_t readsiz, size_t memsiz)
{
	uint64_t len;

	assert(eq);
	assert(st_size >= 0);
	assert(readsiz);

	eq->filesiz = st_size;
	len = eq->filesiz - min(eq->filesiz, (uint64_t) UL_FILEEQ_INTROSIZ);
	eq->readsiz = readsiz;
	if (eq->method->id == UL_FILEEQ_MEMCMP) {
		/* The byte count returned by ul_read_all() must fit in ssize_t. */
		eq->readsiz = min(eq->readsiz, (uint64_t) SSIZE_MAX);
	} else if (len) {
		uint64_t maxdigs = max((size_t) 1, memsiz / UL_SHA256LENGTH);

		eq->readsiz = max(eq->readsiz, (uint64_t) UL_SHA256LENGTH);
		/*
		 * Enlarge the blocks to fit the digest cache budget.  Blocks
		 * are streamed, so they can exceed SIZE_MAX on 32-bit systems.
		 */
		eq->readsiz = max(eq->readsiz, 1 + (len - 1) / maxdigs);
	}
	if (len)
		eq->readsiz = min(eq->readsiz, len);
	eq->blocksmax = len ? 1 + (len - 1) / eq->readsiz : 0;

	/* tests/ts/hardlink/options matches this debug message */
	DBG_OBJ(EQ, eq, ul_debug("set sizes: filesiz=%" PRIu64 ", blocksmax=%" PRIu64 ", readsiz=%" PRIu64,
				eq->filesiz, eq->blocksmax, eq->readsiz));

	reset_fileeq_bufs(eq);
}

static unsigned char *get_buffer(struct ul_fileeq *eq)
{
	if (!eq->buf_a)
		eq->buf_a = malloc(eq->readsiz);
	if (!eq->buf_b)
		eq->buf_b = malloc(eq->readsiz);

	if (!eq->buf_a || !eq->buf_b)
		return NULL;

	if (eq->buf_last == eq->buf_b)
		eq->buf_last = eq->buf_a;
	else
		eq->buf_last = eq->buf_b;

	return eq->buf_last;
}

#define get_cached_nblocks(_d) \
			((_d)->nblocks ? (_d)->nblocks - 1 : 0)

#define get_cached_offset(_e, _d) \
			((_d)->nblocks == 0 ? (off_t) 0 : \
				(off_t) (sizeof((_d)->intro) \
				+ (get_cached_nblocks(_d) * (_e)->readsiz)))


static int get_fd(struct ul_fileeq *eq, struct ul_fileeq_data *data, off_t *off)
{
	off_t o = get_cached_offset(eq, data);

	assert(eq);
	assert(data);


	if (data->fd < 0) {
		DBG_OBJ(DATA, data, ul_debug("open: %s", data->name));
		data->fd = open(data->name, O_RDONLY | O_CLOEXEC);
		if (data->fd < 0)
			return data->fd;

#if defined(POSIX_FADV_SEQUENTIAL) && defined(HAVE_POSIX_FADVISE)
		ignore_result( posix_fadvise(data->fd, o, 0, POSIX_FADV_SEQUENTIAL) );
#endif
		if (o) {
			DBG_OBJ(DATA, data, ul_debug("lseek off=%ju", (uintmax_t) o));
			if (lseek(data->fd, o, SEEK_SET) < 0) {
				int rc = -errno;

				ul_fileeq_data_close_file(data);
				return rc;
			}
		}
	}

	if (off)
		*off = o;

	return data->fd;
}

/*
 * Called when the expected number of bytes has been read from the file.
 * Verify that the file really ends here, i.e. that it has not grown since its
 * size was determined.  If so, mark it as fully read.
 */
static int mark_eof(struct ul_fileeq *eq, struct ul_fileeq_data *data)
{
	struct stat st;
	int rc = 0;

	if (fstat(data->fd, &st) != 0)
		rc = -errno;
	else if ((uint64_t) st.st_size != eq->filesiz)
		rc = -EIO;
	else
		data->is_eof = 1;

	ul_fileeq_data_close_file(data);
	return rc;
}

static void memcmp_reset(struct ul_fileeq *eq, struct ul_fileeq_data *data)
{
	/* only intro[] is cached */
	if (data->nblocks)
		data->nblocks = 1;
	data->is_eof = data->nblocks && eq->filesiz <= sizeof(data->intro);
	/* reset file position; on failure, get_fd() reopens the file */
	if (data->fd >= 0 && lseek(data->fd, get_cached_offset(eq, data), SEEK_SET) < 0)
		ul_fileeq_data_close_file(data);
}

static ssize_t read_block(struct ul_fileeq *eq, struct ul_fileeq_data *data,
				uint64_t n, unsigned char **block)
{
	int fd;
	off_t off = 0;
	ssize_t rsz;
	size_t len;

	if (data->is_eof)
		return 0;

	if (n >= eq->blocksmax)
		return -EINVAL;

	fd = get_fd(eq, data, &off);
	if (fd < 0)
		return fd;

	/* tests/ts/hardlink/options matches this debug message */
	DBG_OBJ(DATA, data, ul_debug(" read block off=%ju", (uintmax_t) off));

	*block = get_buffer(eq);
	if (!*block)
		return -ENOMEM;

	len = min(eq->readsiz, eq->filesiz - (uint64_t) off);
	rsz = ul_read_all(fd, (char *) *block, len);
	if (rsz != (ssize_t) len) {
		ul_fileeq_data_close_file(data);
		return -EIO;
	}
	if ((uint64_t) off + len == eq->filesiz) {
		int rc = mark_eof(eq, data);

		if (rc < 0)
			return rc;
	}
	data->nblocks++;

	DBG_OBJ(DATA, data, ul_debug("  read sz=%zd", rsz));
	return rsz;
}

static ssize_t get_digest(struct ul_fileeq *eq, struct ul_fileeq_data *data,
				uint64_t n, unsigned char **block)
{
	UL_SHA256_CTX ctx;
	off_t off = 0;
	uint64_t remain, len;
	int fd;

	/* return already cached if available */
	if (n < get_cached_nblocks(data)) {
		DBG_OBJ(DATA, data, ul_debug(" digest cached"));
		assert(data->blocks);
		*block = data->blocks + (n * UL_SHA256LENGTH);
		return UL_SHA256LENGTH;
	}

	if (data->is_eof) {
		DBG_OBJ(DATA, data, ul_debug(" file EOF"));
		return 0;
	}

	if (n >= eq->blocksmax)
		return -EINVAL;

	if (!data->blocks) {
		/*
		 * ul_fileeq_set_size() limits blocksmax to the digest cache
		 * budget, so the size of the digest array fits in size_t.
		 */
		DBG_OBJ(DATA, data, ul_debug("  alloc cache %" PRIu64,
					     eq->blocksmax * UL_SHA256LENGTH));
		data->blocks = malloc((size_t) eq->blocksmax * UL_SHA256LENGTH);
		if (!data->blocks)
			return -ENOMEM;
	}

	/*
	 * Stream the block through a fixed-size scratch buffer.  eq->readsiz
	 * can be enlarged well past 1 MiB to stay within the digest cache
	 * budget, so avoid allocating a buffer of size eq->readsiz.
	 */
	if (!eq->buf_hash) {
		eq->buf_hash = malloc(UL_FILEEQ_HASH_BUFSIZ);
		if (!eq->buf_hash)
			return -ENOMEM;
	}

	/* read new block */
	fd = get_fd(eq, data, &off);
	if (fd < 0)
		return fd;

	/* tests/ts/hardlink/options matches this debug message */
	DBG_OBJ(DATA, data, ul_debug(" read digest off=%ju", (uintmax_t) off));

	ul_SHA256Init(&ctx);
	len = min(eq->readsiz, eq->filesiz - (uint64_t) off);
	remain = len;
	while (remain > 0) {
		size_t to_read = min(remain, (uint64_t) UL_FILEEQ_HASH_BUFSIZ);
		ssize_t rsz;

		rsz = read(fd, eq->buf_hash, to_read);
		if (rsz < 0) {
			if (errno == EINTR)
				continue;
			rsz = -errno;
			ul_fileeq_data_close_file(data);
			return rsz;
		}
		if (rsz == 0) {
			/* Never cache a digest of an incomplete block. */
			ul_fileeq_data_close_file(data);
			return -EIO;
		}

		ul_SHA256Update(&ctx, eq->buf_hash, (size_t) rsz);
		remain -= (size_t) rsz;
	}

	if ((uint64_t) off + len == eq->filesiz) {
		int rc = mark_eof(eq, data);

		if (rc < 0)
			return rc;
	}

	/* finalize block digest */
	*block = data->blocks + (n * UL_SHA256LENGTH);
	ul_SHA256Final(*block, &ctx);
	data->nblocks++;

	DBG_OBJ(DATA, data, ul_debug("  hashed %" PRIu64 "B -> %dB digest",
				     len, UL_SHA256LENGTH));
	return UL_SHA256LENGTH;
}

static ssize_t get_intro(struct ul_fileeq *eq, struct ul_fileeq_data *data,
				unsigned char **block)
{
	size_t len = min(eq->filesiz, (uint64_t) sizeof(data->intro));

	if (data->nblocks == 0) {
		int fd = get_fd(eq, data, NULL);

		if (fd < 0)
			return fd;
		if (ul_read_all(fd, (char *) data->intro, len) != (ssize_t) len) {
			ul_fileeq_data_close_file(data);
			return -EIO;
		}
		if (len == eq->filesiz) {
			int rc = mark_eof(eq, data);

			if (rc < 0)
				return rc;
		}
		data->nblocks = 1;
	}

	DBG_OBJ(DATA, data, ul_debug(" return intro"));
	*block = data->intro;
	return len;
}

static ssize_t get_cmp_data(struct ul_fileeq *eq, struct ul_fileeq_data *data,
				uint64_t blockno, unsigned char **block)
{
	if (blockno == 0)
		return get_intro(eq, data, block);

	blockno--;

	switch (eq->method->id) {
	case UL_FILEEQ_MEMCMP:
		return read_block(eq, data, blockno, block);
	case UL_FILEEQ_SHA256:
		return get_digest(eq, data, blockno, block);
	default:
		return -EINVAL;
	}
}

#define CMP(a, b) ((a) > (b) ? 1 : ((a) < (b) ? -1 : 0))

int ul_fileeq(struct ul_fileeq *eq,
	      struct ul_fileeq_data *a, struct ul_fileeq_data *b)
{
	int cmp;
	uint64_t n = 0;

	DBG_OBJ(EQ, eq, ul_debug("--> compare %s %s", a->name, b->name));

	if (eq->method->id == UL_FILEEQ_MEMCMP) {
		memcmp_reset(eq, a);
		memcmp_reset(eq, b);
	}

	do {
		unsigned char *da, *db;
		ssize_t ca, cb;

		DBG_OBJ(EQ, eq, ul_debug("compare block #%" PRIu64, n));

		ca = get_cmp_data(eq, a, n, &da);
		if (ca < 0)
			goto done;
		cb = get_cmp_data(eq, b, n, &db);
		if (cb < 0)
			goto done;
		if (ca != cb || ca == 0) {
			cmp = CMP(ca, cb);
			break;

		}
		cmp = memcmp(da, db, ca);
		DBG_OBJ(EQ, eq, ul_debug("#%" PRIu64 "=%s", n, cmp == 0 ? "match" : "not-match"));
		n++;
	} while (cmp == 0);

	if (cmp == 0) {
		DBG_OBJ(EQ, eq, ul_debug("<-- MATCH"));
		return 1;
	}
done:
	DBG_OBJ(EQ, eq, ul_debug(" <-- NOT-MATCH"));
	return 0;
}

#ifdef TEST_PROGRAM_FILEEQ
# include <getopt.h>

static int self_test(const char *path)
{
	struct ul_fileeq eq;
	struct ul_fileeq_data a, b;
	struct stat st;
	size_t i;

	if (stat(path, &st) < 0)
		err(EXIT_FAILURE, "%s", path);
	if (ul_fileeq_init(&eq, "sha256") < 0)
		errx(EXIT_FAILURE, "cannot initialize sha256");

	/* Exercise large offsets without reading a multi-gigabyte file. */
	if (sizeof(off_t) >= 8) {
		const uint64_t gib = UINT64_C(1) << 30;

		ul_fileeq_set_size(&eq, 5 * gib, 1024 * 1024, 1024 * 1024);
		ul_fileeq_data_init(&a);
		a.nblocks = 1 + 4096; /* intro and 4096 cached digests */
		if ((uint64_t) get_cached_offset(&eq, &a) != 4 * gib + sizeof(a.intro))
			errx(EXIT_FAILURE, "incorrect cached offset");

		ul_fileeq_set_size(&eq, 5 * gib, 1024 * 1024, UL_SHA256LENGTH);
		if (eq.blocksmax != 1 || eq.readsiz != 5 * gib - sizeof(a.intro))
			errx(EXIT_FAILURE, "incorrect block size");
	}
	ul_fileeq_deinit(&eq);

	/* Simulate a file growing or shrinking between stat() and the reads. */
	for (i = 0; i < ARRAY_SIZE(ul_eq_methods); i++) {
		const char *method = ul_eq_methods[i].name;
		int extra;

		if (ul_fileeq_init(&eq, method) < 0)
			errx(EXIT_FAILURE, "cannot initialize %s", method);
		for (extra = -1; extra <= 1; extra++) {
			ul_fileeq_set_size(&eq, st.st_size + extra, 64, 1024);
			ul_fileeq_data_set_file(&a, path);
			ul_fileeq_data_set_file(&b, path);
			if (ul_fileeq(&eq, &a, &b) != (extra == 0))
				errx(EXIT_FAILURE, "%s: incorrect result for %s (extra=%d)",
				     method, path, extra);
			ul_fileeq_data_deinit(&a);
			ul_fileeq_data_deinit(&b);
		}
		ul_fileeq_deinit(&eq);
	}
	puts("OK");
	return EXIT_SUCCESS;
}

int main(int argc, char *argv[])
{
	struct ul_fileeq eq;
	struct ul_fileeq_data a, b, c;
	const char *method = "sha256";
	static const struct option longopts[] = {
		{ "self-test", required_argument, NULL, 's' },
		{ "method", required_argument, NULL, 'm' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	int ch, rc;
	const char *file_a = NULL, *file_b = NULL, *file_c = NULL;
	struct stat st_a, st_b, st_c;

	while ((ch = getopt_long(argc, argv, "m:", longopts, NULL)) != -1) {
		switch (ch) {
		case 's':
			return self_test(optarg);
		case 'm':
			method = optarg;
			break;
		case 'h':
			printf("usage: %s [options] <file> <file>\n"
				"     --self-test <file>             test offsets and file size changes\n"
				" -m, --method <memcmp|sha256>       compare method\n",
				program_invocation_short_name);
			return EXIT_FAILURE;
		}
	}

	if (optind < argc)
		file_a = argv[optind++];
	if (optind < argc)
		file_b = argv[optind++];
	if (optind < argc)
		file_c = argv[optind++];

	if (!file_a || !file_b)
		errx(EXIT_FAILURE, "no files specified, see --help");

	if (stat(file_a, &st_a) != 0 || !S_ISREG(st_a.st_mode))
		errx(EXIT_FAILURE, "%s: wrong file", file_a);
	if (stat(file_b, &st_b) != 0 || !S_ISREG(st_b.st_mode))
		errx(EXIT_FAILURE, "%s: wrong file", file_b);
	if (file_c && (stat(file_c, &st_c) != 0 || !S_ISREG(st_c.st_mode)))
		errx(EXIT_FAILURE, "%s: wrong file", file_c);


	if (st_a.st_size != st_b.st_size ||
	    (file_c && st_a.st_size != st_c.st_size))
		errx(EXIT_FAILURE, "size of the files does not match");


	if (ul_fileeq_init(&eq, method) != 0)
		errx(EXIT_FAILURE, "unsupported method: %s", method);

	ul_fileeq_data_set_file(&a, file_a);
	ul_fileeq_data_set_file(&b, file_b);

	/* 3rd is optional */
	if (file_c)
		ul_fileeq_data_set_file(&c, file_c);

	ul_fileeq_set_size(&eq, st_a.st_size, 1024 * 1024, 4 * 1024);

	rc = ul_fileeq(&eq, &a, &b);

	printf("1st vs. 2nd: %s\n", rc == 1 ? "MATCH" : "NOT-MATCH");
	if (file_c) {
		rc = ul_fileeq(&eq, &a, &c);
		printf("1st vs. 3rd: %s\n", rc == 1 ? "MATCH" : "NOT-MATCH");

		rc = ul_fileeq(&eq, &b, &c);
		printf("2nd vs. 3rd: %s\n", rc == 1 ? "MATCH" : "NOT-MATCH");
	}

	ul_fileeq_data_deinit(&a);
	ul_fileeq_data_deinit(&b);

	if (file_c)
		ul_fileeq_data_deinit(&c);

	ul_fileeq_deinit(&eq);
	return EXIT_SUCCESS;
}
#endif /* TEST_PROGRAM_FILEEQ */
