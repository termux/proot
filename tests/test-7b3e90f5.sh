if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which cmp)" ]; then
    exit 125;
fi

# PRoot handles the end of a few syscalls at the time they start, when
# it knows their result already: it answers them, or it makes them in
# place of the tracee.  Nobody has to notice.  Without seccomp, PRoot
# still waits for the kernel: compare with that, and with the system
# without PRoot.
#
# 32-bit programs keep the usual way.  They are run where they can be
# built: x86 ones on x86_64 hosts, ARM ones on aarch64 hosts with a
# cross compiler.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
mkdir "${DIR}"

NATIVE=${DIR}/early_exit
M32=${DIR}/early_exit-m32

PROBE=$(which timeout || true)
if [ -n "${PROBE}" ]; then
    PROBE="${PROBE} -s KILL 10"
fi

# Run a command in a new empty directory, always the same.
run() {
    rm -rf "${DIR}/cwd"
    mkdir "${DIR}/cwd"
    (cd "${DIR}/cwd" && "$@")
}

if ! gcc "${SCRIPT_DIR}/early_exit.c" -o "${NATIVE}" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# Only the helpers that work: on Termux, "gcc -m32" builds 32-bit
# programs that crash or spin at startup.
HELPERS=${NATIVE}
for COMPILE in "gcc -m32 -static" "gcc -m32" "arm-linux-gnueabihf-gcc -static"; do
    if ${COMPILE} "${SCRIPT_DIR}/early_exit.c" -o "${M32}" >/dev/null 2>&1 \
    && run ${PROBE} env PROOT_NO_SECCOMP=1 ${PROOT} "${M32}" >/dev/null 2>&1; then
        HELPERS="${HELPERS} ${M32}"
        break
    fi
done

# Not for 32-bit programs: PRoot tells them that the machine is a 32-bit
# one.
run "${NATIVE}" > "${DIR}/system"
run env -u PROOT_NO_SECCOMP ${PROOT} "${NATIVE}" > "${DIR}/early"
cmp "${DIR}/system" "${DIR}/early"

# PRoot has this option on Android only.
ASHMEM=
if run ${PROOT} --ashmem-memfd "${NATIVE}" >/dev/null 2>&1; then
    ASHMEM="-0 --ashmem-memfd"
fi

for HELPER in ${HELPERS}; do
    for OPTIONS in "" "-0" "-0 -l -L" "-k 6.17.0"; do
        run env PROOT_NO_SECCOMP=1 ${PROOT} ${OPTIONS} "${HELPER}" > "${DIR}/usual"
        run env -u PROOT_NO_SECCOMP ${PROOT} ${OPTIONS} "${HELPER}" > "${DIR}/early"
        cmp "${DIR}/usual" "${DIR}/early"
    done

    # Without these options, the end of the syscalls about metadata
    # isn't handled, so they already stop only once.
    for OPTIONS in "-0" "-l" "-0 -l -L" "-i 1234:5678" ${ASHMEM:+"${ASHMEM}"}; do
        run env PROOT_NO_SECCOMP=1 ${PROOT} ${OPTIONS} "${HELPER}" metadata > "${DIR}/usual"
        run env -u PROOT_NO_SECCOMP ${PROOT} ${OPTIONS} "${HELPER}" metadata > "${DIR}/early"
        cmp "${DIR}/usual" "${DIR}/early"
    done
done

rm -rf "${DIR}"
