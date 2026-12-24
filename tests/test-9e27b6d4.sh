if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ]; then
    exit 125;
fi

# Android's app policy raises SIGSYS on the ftruncate(2) of the 32-bit
# programs: its own C library uses ftruncate64(2) only.  PRoot replaces it
# with the latter, but always passed the length as ARM programs do: on
# x86, the files became 4 GiB times too large.  A negative length was
# taken for a large positive one, on both.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")

mkdir "${DIR}"

# Only the programs that work: on Termux, "gcc -m32" builds 32-bit
# programs that crash or spin at startup.
PROGRAM=
for COMPILE in "gcc -m32" "gcc -m32 -static" "arm-linux-gnueabihf-gcc -static" "gcc"; do
    if ${COMPILE} -D_FILE_OFFSET_BITS=64 "${SCRIPT_DIR}/blocked_ftruncate.c" -o "${DIR}/blocked_ftruncate" >/dev/null 2>&1 \
    && timeout -s KILL 10 "${DIR}/blocked_ftruncate" --trap true >/dev/null 2>&1; then
        PROGRAM=${DIR}/blocked_ftruncate
        break
    fi
done
if [ -z "${PROGRAM}" ]; then
    rm -rf "${DIR}"
    exit 125
fi

STATUS=0
for VARIABLE in PROOT_VERBOSE=0 PROOT_NO_SECCOMP=1; do
    env ${VARIABLE} "${PROGRAM}" --trap ${PROOT} "${PROGRAM}" "${DIR}/file" || STATUS=$?
done

rm -rf "${DIR}"
exit ${STATUS}
