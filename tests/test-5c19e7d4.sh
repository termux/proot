if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which timeout)" ] || [ -z "$(which grep)" ]; then
    exit 125;
fi

# Many builds of Linux 4.14 for Android consider that a process has a
# signal to handle once ptrace(2) has stopped it, until it is back to
# user-space.  A syscall that is stopped by PRoot when it starts is then
# interrupted for no reason, and clone(2) starts again forever: programs
# hung as soon as they created a process.
#
# Other kernels don't have this bug, so this test only checks there that
# the syscalls PRoot runs again have no other problem.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
GUEST_DIR=/this_shall_not_exist_outside_proot
mkdir "${DIR}"
touch "${DIR}/file"

if ! gcc -pthread "${SCRIPT_DIR}/interrupted_syscalls.c" -o "${DIR}/interrupted_syscalls" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

for OPTION in "" -0; do
    if ! timeout -s KILL 60 env PROOT_DONT_POLLUTE_ROOTFS=1 ${PROOT} ${OPTION} -b "${DIR}:${GUEST_DIR}" \
            "${DIR}/interrupted_syscalls" "${GUEST_DIR}/file" > "${DIR}/output" 2>&1 \
    || ! grep -q '^ok$' "${DIR}/output"; then
        cat "${DIR}/output"
        rm -rf "${DIR}"
        exit 1
    fi
done

rm -rf "${DIR}"
