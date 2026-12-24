if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which timeout)" ] || [ -z "$(which grep)" ]; then
    exit 125;
fi

# A new process is stopped until its parent has reported it to PRoot.  A
# parent that is killed in the middle of fork(2) never does so, and the
# new process remained stopped forever: whoever waited for it, for the
# end of a pipe it holds for instance, was stuck, and PRoot never ended.
#
# "kill -9" isn't the only way to get there: the kernel kills the other
# threads of a process when one of them calls exit_group(2) or execve(2).

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc -pthread "${SCRIPT_DIR}/lost_children.c" -o "${DIR}/lost_children" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# PRoot reports what it hasn't freed when it exits.
for VAR in "" PROOT_NO_SECCOMP=1; do
    if ! timeout -s KILL 60 env ${VAR} ${PROOT} "${DIR}/lost_children" > "${DIR}/output" 2>&1 \
    || ! grep -q '^ok$' "${DIR}/output" \
    || grep -q Tracee "${DIR}/output"; then
        cat "${DIR}/output"
        rm -rf "${DIR}"
        exit 1
    fi
done

rm -rf "${DIR}"
