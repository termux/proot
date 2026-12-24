if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ]; then
    exit 125;
fi

# PRoot emulates statx(2) where the kernel doesn't have it, or where an
# outer seccomp policy raises SIGSYS, as Android's did.  In this latter
# case, without seccomp acceleration, it was emulated at the exit stage
# already, then once again when SIGSYS was delivered.  The first result
# had replaced the descriptor on ARM, so the second one was about
# descriptor 0, and the number of the syscall on x86, so it ended with
# ENOSYS.
#
# The emulated statx(2) also said that all the files were on device 0, so
# programs could take two files for the same one.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")

mkdir "${DIR}"

PROGRAM=${DIR}/blocked_statx
if ! gcc "${SCRIPT_DIR}/blocked_statx.c" -o "${PROGRAM}" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# 32-bit programs may need statx(2) to start, PRoot itself included.
if ! "${PROGRAM}" --trap ${PROOT} --version >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

STATUS=0
for VARIABLE in PROOT_VERBOSE=0 PROOT_NO_SECCOMP=1; do
    for OPTIONS in "" "-0"; do
        env ${VARIABLE} "${PROGRAM}" --trap ${PROOT} ${OPTIONS} "${PROGRAM}" "${DIR}" || STATUS=$?
    done
done

# With seccomp acceleration, PRoot can't see that another filter denies
# this syscall.  Neither can it without, before Linux 4.8.
if env PROOT_NO_SECCOMP=1 "${PROGRAM}" --deny ${PROOT} "${PROGRAM}" "${DIR}" >/dev/null 2>&1; then
    env PROOT_NO_SECCOMP=1 "${PROGRAM}" --deny ${PROOT} -0 "${PROGRAM}" "${DIR}" || STATUS=$?
fi

rm -rf "${DIR}"
exit ${STATUS}
