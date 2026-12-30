if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which chmod)" ] || [ -z "$(which grep)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of read-only files and directories are relaxed
# for the syscalls that need it.  This used to last until the next syscall
# of the same process: a mode set by another one in between was lost, and
# processes that wrote to the same directory took the permissions away
# from each other.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/relaxed_modes.c" -o "${DIR}/relaxed_modes" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

STATUS=0
for NO_SECCOMP in "" PROOT_NO_SECCOMP=1; do
    WORK=${DIR}/work${NO_SECCOMP}
    mkdir "${WORK}"
    if ! (cd "${WORK}" && env ${NO_SECCOMP} ${PROOT} -0 ../relaxed_modes > ../output 2>&1) \
    || ! grep -q '^ok$' "${DIR}/output"; then
        cat "${DIR}/output"
        STATUS=1
    fi
done

chmod -R u+rwx "${DIR}"
rm -rf "${DIR}"
exit ${STATUS}
