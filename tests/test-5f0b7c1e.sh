if [ -z "$(which timeout)" ] || [ -z "$(which script)" ] || [ -z "$(which cat)" ] || [ -z "$(which sleep)" ]; then
    exit 125;
fi

# Regression test: a cat(1) that waits for a terminal must not freeze
# the other tracees.  cat of coreutils 9.12 waits in splice(2), which
# holds the lock of its pipe, and proot blocked on this lock when it
# probed the shadow of this pipe (see pipe_shadow.c).

TMP=$(mktemp)
sleep 5 | timeout 4 script -qec "${PROOT} sh -c '(sleep 2; echo alive > ${TMP}) & cat'" /dev/null > /dev/null || true
RESULT=$(cat ${TMP})
rm -f ${TMP}
[ "${RESULT}" = "alive" ]
