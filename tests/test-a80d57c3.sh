if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which cat)" ] || \
   [ -z "$(which stat)" ] || [ -z "$(which readlink)" ]; then
    exit 125;
fi

# link2symlink copies a file that has no name, made with O_TMPFILE, when
# linkat(2) gives it one.  It removed what was at this name first, while
# linkat(2) never replaces anything: it fails with EEXIST.  This also
# requires that a copy that can't be completed is removed.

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

# PRoot makes the copies: with this limit, it can't complete the one of
# the large file.  The guest lifts the limit for its own programs.
set +e
RESULT=$(ulimit -S -f 2048; ${PROOT} -l sh -c '
ulimit -S -f "$(ulimit -H -f)"
cd "$1" || exit 1
./link_unnamed new 1; echo "new $? $(cat new)"
./link_unnamed new 2; echo "file $? $(cat new)"

echo 3 > a; ln a b
./link_unnamed b 4; echo "hard link $? $(cat a) $(cat b) $(stat -c %h a)"

mkdir dir; ./link_unnamed dir 5; echo "directory $?"
ln -s missing link; ./link_unnamed link 6; echo "symlink $? $(readlink link)"

./link_unnamed large 7 4194304; echo "large file $?"
./link_unnamed large 8; echo "next try $? $(cat large)"
' sh "${DIR}" 2>&1)
set -e

rm -rf "${DIR}"

# 17 is EEXIST, 27 is EFBIG.
EXPECTED='new 0 1
file 17 1
hard link 17 3 3 2
directory 17
symlink 17 missing
large file 27
next try 0 8'

if [ "${RESULT}" != "${EXPECTED}" ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
