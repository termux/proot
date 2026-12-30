if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which cat)" ] || [ -z "$(which find)" ] || \
   [ -z "$(which rm)" ] || [ -z "$(which stat)" ]; then
    exit 125;
fi

# link2symlink copies a file that has no name, made with O_TMPFILE, when
# linkat(2) gives it one.  If PRoot was killed meanwhile, the incomplete
# copy stayed at this name, so the next linkat(2) failed with EEXIST.
# The copy is made under a temporary name instead, and it is removed if
# it can't be completed.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
SIZE=268435456
mkdir "${DIR}" "${DIR}/d"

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

# The unnamed files are made in the current directory.
cd "${DIR}"

set +ex

# Kill PRoot as soon as it has written something, whatever the name is.
# The copy may be completed before it is killed, then try again.
RESULT='never killed in time'
TRY=0
while [ ${TRY} -lt 10 ]; do
    TRY=$((TRY + 1))
    rm -rf d
    mkdir d

    # PRoot can't remove its own temporary files either.
    env PROOT_TMP_DIR="${DIR}" ${PROOT} -l ./link_unnamed d/new first ${SIZE} >/dev/null 2>&1 &
    PID=$!
    while [ -z "$(find d -type f -size +0c 2>/dev/null)" ] && kill -0 ${PID} 2>/dev/null; do
        :
    done
    kill -9 ${PID} 2>/dev/null
    wait ${PID} 2>/dev/null

    if [ "$(stat -c %s d/new 2>/dev/null)" != ${SIZE} ]; then
        ${PROOT} -l ./link_unnamed d/new second
        RESULT="next try $? $(stat -c %s d/new)"
        break
    fi
done

# The guest can remove what is left.
${PROOT} -l rm -r d
[ -e d ] && RESULT="${RESULT}, directory not removed"

# With this limit, PRoot can't complete the copy: nothing is left.
mkdir e
(ulimit -S -f 2048; ${PROOT} -l sh -c 'ulimit -S -f "$(ulimit -H -f)"; "$@"' sh \
    ./link_unnamed e/new third 4194304)
RESULT="${RESULT}, too large $? $(find e -type f)"

set -e

cd "${DIR}/.."
rm -rf "${DIR}"

if [ "${RESULT}" = 'never killed in time, too large 27 ' ]; then
    exit 125
fi

# 27 is EFBIG.
if [ "${RESULT}" != 'next try 0 6, too large 27 ' ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
