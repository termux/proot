if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which sleep)" ] || [ -z "$(which awk)" ] || [ -z "$(which grep)" ] || [ -z "$(which cat)" ] || [ -z "$(which seq)" ]; then
    exit 125;
fi

# The signal mask survives execve(2), and an Android app that starts
# PRoot with ProcessBuilder passes on the one of its Java threads, which
# block SIGQUIT, SIGUSR1 and SIGPIPE.  The handlers of PRoot never ran
# then: SIGQUIT stayed pending instead of killing the tracees (#436),
# SIGUSR1 didn't print the talloc hierarchy, and a blocked SIGALRM would
# have silenced the timer of the shadow pipes.  PRoot unblocks the
# signals it handles for itself, while its tracees keep the mask they
# inherited.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/blocked_signals.c" -o "${DIR}/blocked_signals" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# The state of a process, empty once it is gone: a killed one is a
# zombie until its new parent reaps it.
state() {
    awk '{ print $3 }' /proc/"$1"/stat 2>/dev/null || true
}

# The mask of blocked signals of a process, in hexadecimal.
blocked() {
    awk '/^SigBlk:/ { print $2 }' /proc/"$1"/status
}

# Whether bit $2 (signal number - 1) is set in the hexadecimal mask $1.
has_bit() {
    awk -v mask="$1" -v bit="$2" 'BEGIN {
        n = 0
        for (i = 1; i <= length(mask); i++)
            n = n * 16 + index("0123456789abcdef", substr(mask, i, 1)) - 1
        exit !(int(n / 2 ^ bit) % 2)
    }'
}

fail() {
    kill -KILL ${PROOT_PID} ${TRACEE} 2>/dev/null || true
    rm -rf "${DIR}" "${TMPDIR}"/prooted-${PROOT_PID}-*
    exit 1
}

${DIR}/blocked_signals ${PROOT} sh -c 'echo $$ > "$1"; exec sleep 60' sh "${DIR}/pid" &
PROOT_PID=$!

for I in $(seq 1 100); do
    if [ -s "${DIR}/pid" ]; then
        break
    fi
    sleep 0.1
done
TRACEE=$(cat "${DIR}/pid")
test -n "${TRACEE}" || fail

# The tracee kept SIGQUIT (bit 2), SIGUSR1 (bit 9), SIGPIPE (bit 12)
# and SIGALRM (bit 13) blocked, PRoot unblocked the handled ones.
MASK=$(blocked ${TRACEE})
has_bit ${MASK} 2 || fail
has_bit ${MASK} 9 || fail
has_bit ${MASK} 12 || fail
has_bit ${MASK} 13 || fail
MASK=$(blocked ${PROOT_PID})
has_bit ${MASK} 2 && fail
has_bit ${MASK} 9 && fail
has_bit ${MASK} 13 && fail

kill -QUIT ${PROOT_PID}

for I in $(seq 1 50); do
    STATE=$(state ${TRACEE})
    if [ -z "${STATE}" ] || [ "${STATE}" = Z ]; then
        break
    fi
    sleep 0.1
done

if [ -n "${STATE}" ] && [ "${STATE}" != Z ]; then
    fail
fi

wait ${PROOT_PID} || true
rm -rf "${DIR}"
