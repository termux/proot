if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which cmp)" ]; then
    exit 125;
fi

# The kernel sees a single link where link2symlink faked several ones, so
# their number is corrected in what the stat(2) family returns.  It was
# not when fstatat(2) is given an empty path, that is, when it is about a
# descriptor: a file with 3 links had only one then.  That is how some C
# libraries make fstat(3), glibc 2.36 of Debian 12 for instance.
#
# Moreover, the whole structure was replaced instead of this number.
# PRoot gave its own to 32-bit x86 programs, whose layout isn't the same,
# and undid what --root-id had changed when it was used after
# --link2symlink.  It also described another file when a descriptor was
# opened on a removed one whose name was used again.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
mkdir "${DIR}" "${DIR}/files"

NATIVE=${DIR}/link_count
M32=${DIR}/link_count-m32

PROBE=$(which timeout || true)
if [ -n "${PROBE}" ]; then
    PROBE="${PROBE} -s KILL 10"
fi

if ! gcc "${SCRIPT_DIR}/link_count.c" -o "${NATIVE}" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

cd "${DIR}/files"
echo content > a
echo content > single

# Only the helpers that work: on Termux, "gcc -m32" builds 32-bit
# programs that crash or spin at startup.
HELPERS=${NATIVE}
for COMPILE in "gcc -m32 -static" "gcc -m32" "arm-linux-gnueabihf-gcc -static"; do
    if ${COMPILE} "${SCRIPT_DIR}/link_count.c" -o "${M32}" >/dev/null 2>&1 \
    && ${PROBE} ${PROOT} "${M32}" single 1 >/dev/null 2>&1; then
        HELPERS="${HELPERS} ${M32}"
        break
    fi
done

${PROOT} -l sh -c 'ln a b && ln b c'

for HELPER in ${HELPERS}; do
    "${HELPER}" single 1 > "${DIR}/expected"

    for OPTIONS in "-l" "-0 -l" "-l -0" "-0 -l -L"; do
        for NAME in a c; do
            ${PROOT} ${OPTIONS} "${HELPER}" ${NAME} 3 > "${DIR}/result"
            cmp "${DIR}/expected" "${DIR}/result"
            env PROOT_NO_SECCOMP=1 ${PROOT} ${OPTIONS} "${HELPER}" ${NAME} 3 > "${DIR}/result"
            cmp "${DIR}/expected" "${DIR}/result"
        done
        ${PROOT} ${OPTIONS} "${HELPER}" single 1 > "${DIR}/result"
        cmp "${DIR}/expected" "${DIR}/result"
    done
done

# The number of links as it is now, not as it was at open(2).
${PROOT} -l sh -c "exec 3< a; ln c d; ${NATIVE} - 4 <&3"

mkdir "${DIR}/empty"
cd "${DIR}/empty"
for HELPER in ${HELPERS}; do
    ${PROOT} -l "${HELPER}"
    env PROOT_NO_SECCOMP=1 ${PROOT} -l "${HELPER}"
done

cd /
rm -rf "${DIR}"
