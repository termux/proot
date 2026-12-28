if [ -z "$(which mcookie)" ] || [ -z "$(which mkfifo)" ] || [ -z "$(which timeout)" ] || [ -z "$(which true)" ] || [ ! -r /proc/self/stat ]; then
    exit 125;
fi

# With -0 PRoot keeps a descriptor on each file whose permissions it has
# relaxed for a process, until this one makes another syscall.  It must
# not keep any on the files whose permissions can't be changed, as those
# in /proc: a few processes that wait after they have read one of them
# would use up all the descriptors, and no program could be started then.

DIR=${TMPDIR:?}/$(mcookie)
mkdir "${DIR}"
mkfifo "${DIR}/ready" "${DIR}/go"

set +e
RESULT=$(ulimit -n 32; timeout -s KILL 60 ${PROOT} -0 sh -c '
exec 3<>"$1/ready" 4<>"$1/go"

for i in 1 2 3 4 5 6 7 8; do
    (read x < /proc/self/stat; echo ready >&3; read x <&4) &
done
for i in 1 2 3 4 5 6 7 8; do
    read x <&3
done

"$2"; echo "program $?"

for i in 1 2 3 4 5 6 7 8; do
    echo go >&4
done
wait
' sh "${DIR}" "$(which true)" 2>&1)
set -e

rm -rf "${DIR}"

if [ "${RESULT}" != "program 0" ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
