if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ]; then
    exit 125;
fi

# On x86_64, PRoot tells the ABI of a tracee from the registers it saved
# at its previous syscall, and a new thread or process has none.  It thus
# took the first syscall of a 32-bit one for a 64-bit one when it looked
# up whether the end of this syscall has to be handled: the number of the
# 32-bit execve(2) is the one of the 64-bit munmap(2).  Every program
# that 32-bit shells or make(1) started through vfork(2) crashed.
#
# The scenarios run as 32-bit programs too, where they can be built: x86
# ones on x86_64 hosts, ARM ones on aarch64 hosts with a cross compiler.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

NATIVE=${DIR}/first_syscall
M32=${DIR}/first_syscall-m32

PROBE=$(which timeout || true)
if [ -n "${PROBE}" ]; then
    PROBE="${PROBE} -s KILL 10"
fi

# Only the helpers that work: on Termux, "gcc -m32" builds 32-bit
# programs that crash or spin at startup.
runs() {
    ${PROBE} ${PROOT} "$1" executed >/dev/null 2>&1
}

if ! gcc -pthread "${SCRIPT_DIR}/first_syscall.c" -o "${NATIVE}" >/dev/null 2>&1 || ! runs "${NATIVE}"; then
    rm -rf "${DIR}"
    exit 125
fi

HELPERS=${NATIVE}
for COMPILE in "gcc -m32 -static" "gcc -m32" "arm-linux-gnueabihf-gcc -static"; do
    if ${COMPILE} -pthread "${SCRIPT_DIR}/first_syscall.c" -o "${M32}" >/dev/null 2>&1 && runs "${M32}"; then
        HELPERS="${HELPERS} ${M32}"
        break
    fi
done

for SECCOMP in on off; do
    if [ ${SECCOMP} = off ]; then
        export PROOT_NO_SECCOMP=1
    fi

    for HELPER in ${HELPERS}; do
        for CREATION in thread fork vfork; do
            for FIRST in execve getcwd; do
                ${PROBE} ${PROOT} -b "${DIR}:/first_syscall" -w /first_syscall \
                    "${HELPER}" ${CREATION} ${FIRST} /first_syscall
            done
        done
    done
done

rm -rf "${DIR}"
