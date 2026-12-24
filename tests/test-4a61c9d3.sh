if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ ! -r /dev/ashmem ] || [ ! -w /dev/ashmem ]; then
    exit 125;
fi

# With --ashmem-memfd, PRoot replaced ftruncate(2) on a "memfd" with an
# ioctl(2), then took it for fstat(2): it wrote the size of the file at an
# address made from the number of this ioctl(2).  This damaged the memory
# of the programs that had something there.
#
# It didn't support ftruncate64(2) and fstat64(2) either, that is what the
# 32-bit programs use: the size of their "memfd" was always 0.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")

mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/ashmem_size.c" -o "${DIR}/ashmem_size" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# PRoot has this option on Android only.  It has no effect on the systems
# that support memfd_create(2), unless PRoot is told to believe otherwise.
STATUS=0
for VARIABLE in PROOT_VERBOSE=0 PROOT_NO_SECCOMP=1; do
    for OPTIONS in "--ashmem-memfd" "-0 --ashmem-memfd"; do
        if ! env ${VARIABLE} ${PROOT} ${OPTIONS} true >/dev/null 2>&1; then
            rm -rf "${DIR}"
            exit 125
        fi

        STATUS=0
        env PROOT_ASSUME_MEMFD_UNSUPPORTED=1 ${VARIABLE} ${PROOT} ${OPTIONS} "${DIR}/ashmem_size" || STATUS=$?
        if [ ${STATUS} -ne 0 ]; then
            break 2
        fi
    done
done

rm -rf "${DIR}"
exit ${STATUS}
