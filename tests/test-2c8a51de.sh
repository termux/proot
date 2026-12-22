if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which cmp)" ]; then
    exit 125;
fi

# PRoot needs only a few calls of ioctl(2), prctl(2), prlimit64(2) and
# setrlimit(2), and its seccomp filter lets the other ones go, according
# to their arguments.  The ones PRoot handles thus have to be listed in
# the filter too ("args_filters" in src/syscall/seccomp.c), otherwise
# they silently get the result of the kernel: compare with what happens
# without the filter.
#
# The calls are also made by a 32-bit program where it can be built: an
# x86 one on x86_64 hosts, an ARM one on aarch64 hosts with a cross
# compiler.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

NATIVE=${DIR}/filter_args
M32=${DIR}/filter_args-m32

PROBE=$(which timeout || true)
if [ -n "${PROBE}" ]; then
    PROBE="${PROBE} -s KILL 10"
fi

# Only the helpers that work: on Termux, "gcc -m32" builds 32-bit
# programs that crash or spin at startup.
runs() {
    ${PROBE} ${PROOT} "$1" nothing >/dev/null 2>&1
}

if ! gcc "${SCRIPT_DIR}/filter_args.c" -o "${NATIVE}" >/dev/null 2>&1 || ! runs "${NATIVE}"; then
    rm -rf "${DIR}"
    exit 125
fi

HELPERS=${NATIVE}
for COMPILE in "gcc -m32 -static" "gcc -m32" "arm-linux-gnueabihf-gcc -static"; do
    if ${COMPILE} "${SCRIPT_DIR}/filter_args.c" -o "${M32}" >/dev/null 2>&1 && runs "${M32}"; then
        HELPERS="${HELPERS} ${M32}"
        break
    fi
done

# The limits of PRoot are the ones the shell gives it.
ulimit -S -s 8192 || true

for HELPER in ${HELPERS}; do
    env -u PROOT_NO_SECCOMP ${PROOT} -0 "${HELPER}" < /dev/null > "${DIR}/filtered"
    env PROOT_NO_SECCOMP=1 ${PROOT} -0 "${HELPER}" < /dev/null > "${DIR}/unfiltered"
    cmp "${DIR}/filtered" "${DIR}/unfiltered"
done

rm -rf "${DIR}"
