if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which stat)" ]; then
    exit 125;
fi

# link2symlink copies a file that has no name, made with O_TMPFILE, when
# linkat(2) gives it one.  The copy didn't have the mode of this file:
# the umask of PRoot was applied, though the one of the guest had been
# already, and the set-user-ID bit was lost.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/link_unnamed.c" -o "${DIR}/link_unnamed" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# Not all kernels and filesystems have O_TMPFILE.
STATUS=0
(cd "${DIR}" && ./link_unnamed probe probe) || STATUS=$?
if [ ${STATUS} -eq 125 ]; then
    rm -rf "${DIR}"
    exit 125
fi

set +e
RESULT=$(cd "${DIR}" && umask 077 && for MODE in 666 4755 400; do
    ${PROOT} -l ./link_unnamed "mode-${MODE}" content 7 "${MODE}" 2>&1
    echo "$? $(stat -c %a "mode-${MODE}")"
done)
set -e

rm -rf "${DIR}"

EXPECTED='0 666
0 4755
0 400'

if [ "${RESULT}" != "${EXPECTED}" ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
