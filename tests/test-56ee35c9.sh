if [ -z "$(which mcookie)" ] || [ -z "$(which sleep)" ] || [ -z "$(which awk)" ] || [ -z "$(which cat)" ] || [ -z "$(which seq)" ] || [ -z "$(which uname)" ]; then
    exit 125;
fi

# PTRACE_O_EXITKILL appeared in Linux 3.8.
if ! uname -r | awk -F. '{ exit !($1 > 3 || ($1 == 3 && $2 >= 8)) }'; then
    exit 125;
fi

# PRoot kills its tracees when it exits or gets a fatal signal it can
# handle, but not when it is killed by SIGKILL -- the OOM killer, an
# Android app that stops its PRoot process (#436), ...  The tracees kept
# running untraced then: every syscall of the seccomp filter of PRoot
# failed with ENOSYS -- accept(2) among them, so a server kept its port
# without serving it -- and without seccomp the paths weren't translated
# at all.  The kernel kills them now (PTRACE_O_EXITKILL, Linux >= 3.8).

DIR=${TMPDIR:?}/$(mcookie)
mkdir "${DIR}"

# The state of a process, empty once it is gone: a killed one is a
# zombie until its new parent reaps it.
state() {
    awk '{ print $3 }' /proc/"$1"/stat 2>/dev/null || true
}

for SECCOMP in on off; do
    if [ ${SECCOMP} = off ]; then
        export PROOT_NO_SECCOMP=1
    fi

    rm -f "${DIR}/pid"
    ${PROOT} sh -c 'echo $$ > "$1"; exec sleep 60' sh "${DIR}/pid" &
    PROOT_PID=$!

    for I in $(seq 1 100); do
        if [ -s "${DIR}/pid" ]; then
            break
        fi
        sleep 0.1
    done
    TRACEE=$(cat "${DIR}/pid")
    test -n "${TRACEE}"

    kill -KILL ${PROOT_PID}
    wait ${PROOT_PID} || true

    # Killed this way, PRoot leaves its temporary files behind.
    rm -rf "${TMPDIR}"/prooted-${PROOT_PID}-*

    for I in $(seq 1 50); do
        STATE=$(state ${TRACEE})
        if [ -z "${STATE}" ] || [ "${STATE}" = Z ]; then
            break
        fi
        sleep 0.1
    done

    if [ -n "${STATE}" ] && [ "${STATE}" != Z ]; then
        kill -KILL ${TRACEE} 2>/dev/null || true
        rm -rf "${DIR}"
        exit 1
    fi
done

unset PROOT_NO_SECCOMP
rm -rf "${DIR}"
