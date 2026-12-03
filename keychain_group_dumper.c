/*
 * keychain_group_dumper
 *
 * Reads a file (e.g. an entitlements / provisioning XML blob), locates the
 * "keychain-access-groups" key and prints every <string> entry found in the
 * array that follows it.
 *
 * Reconstructed from the compiled x86_64 Mach-O image.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define READ_CHUNK  0x2000
#define ARRAY_CHUNK 0x800

#define ERR_NOMEM   (-4)
#define ERR_NOARRAY (-10)
#define ERR_NOSTR   (-11)

/*
 * Linear search for pat inside buf.
 * Returns the byte offset of the first match, or -1.
 * A match that ends exactly at the end of buf is not reported.
 */
int findKey(const char *buf, size_t len, const void *pat, size_t patLen)
{
	const char *p;
	const char *end;

	if (len > patLen) {
		p = buf;
		end = buf + (len - patLen);
		for (; p != end; p++) {
			if (memcmp(p, pat, patLen) == 0)
				return (int)(p - buf);
		}
		return -1;
	} else {
		return -1;
	}
}

/*
 * buf holds the bytes that follow the key.  The region is bounded by
 * "</array>"; every "<string>...</string>" inside it is printed on its own
 * line.  buf is modified in place.
 */
int parseArray(char *buf, int len)
{
	const long openLen = 8;   /* strlen("<string>")  */
	const long closeLen = 9;  /* strlen("</string>") */
	char *p;
	int end;
	int i;
	int j;

	end = findKey(buf, (size_t)len, "</array>", 8);
	if (end < 0)
		return ERR_NOARRAY;

	p = buf;
	for (;;) {
		i = findKey(p, (size_t)end, "<string>", openLen);
		if (i < 0)
			break;

		p += i + openLen;
		end -= i + openLen;

		j = findKey(p, (size_t)end, "</string>", closeLen);
		if (j < 0)
			return ERR_NOSTR;

		p[j] = '\0';
		if (j > 0)
			printf("%s\n", p);

		p += j + closeLen;
		end -= j + closeLen;
	}
	return 0;
}

const char *g_key = "<key>keychain-access-groups</key>";

/*
 * Stream the file looking for g_key, then read the array that follows it and
 * hand it to parseArray().
 */
int parse(const char *path)
{
	int ret = 0;
	int fd = -1;
	char *buf = NULL;
	int offset;
	size_t keyLen;
	int n;
	int m;
	int idx;

	buf = malloc(READ_CHUNK);
	if (buf == NULL) {
		ret = ERR_NOMEM;
		goto out;
	}

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		ret = errno;
		goto out;
	}

	offset = 0;
	keyLen = strlen(g_key);
	do {
		n = pread(fd, buf, READ_CHUNK, offset);
		if (n <= 0)
			break;

		idx = findKey(buf, (size_t)n, g_key, keyLen);
		if (idx > 0) {
			m = pread(fd, buf, ARRAY_CHUNK, offset + idx + keyLen);
			if (m <= 0) {
				ret = errno;
				break;
			}
			ret = parseArray(buf, m);
			break;
		}
		offset += n - keyLen;
	} while (n >= READ_CHUNK);

out:
	if (fd >= 0)
		close(fd);
	if (buf != NULL)
		free(buf);
	return ret;
}

int main(int argc, char **argv)
{
	int rc = 0;

	if (argc < 2) {
		rc = -1;
	} else {
		int ret = parse(argv[1]);

		if (ret == 0)
			rc = 0;
		else
			rc = ret;
	}
	return rc;
}
