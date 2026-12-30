#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* link_unnamed NAME CONTENT [SIZE [MODE]]: write CONTENT in a file
 * without a name, extend it to SIZE bytes, set its mode to the octal
 * number MODE, then give it the name NAME.  Exit with the errno
 * linkat(2) failed with, or 0, or 125 if there is no such file to give a
 * name to.  */
int main(int argc, char **argv)
{
	char path[64];
	size_t size;
	int fd;

	if (argc < 3)
		return EXIT_FAILURE;

	fd = open(".", O_TMPFILE | O_RDWR, 0600);
	if (fd < 0)
		return 125;

	size = strlen(argv[2]);
	if (write(fd, argv[2], size) != (ssize_t) size)
		return 125;

	if (argc > 3 && ftruncate(fd, atol(argv[3])) < 0)
		return 125;

	if (argc > 4 && fchmod(fd, strtol(argv[4], NULL, 8)) < 0)
		return 125;

	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	return linkat(AT_FDCWD, path, AT_FDCWD, argv[1], AT_SYMLINK_FOLLOW) == 0 ? EXIT_SUCCESS : errno;
}
