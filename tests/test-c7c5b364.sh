if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which timeout)" ] || [ -z "$(which true)" ] || [ -z "$(which grep)" ]; then
    exit 125;
fi

# When PRoot hears of a new process from its parent first, it checks that
# this process isn't dead already: it may have been killed meanwhile, and
# what PRoot would remember about it is never freed then.
#
# It asked the kernel, which doesn't know a PRoot that runs inside another
# PRoot as a tracer, and always answered to this one that there's no such
# process.  The nested PRoot ignored the new process then, which remained
# stopped forever.  Which one is heard of first is a matter of luck, but no
# program got beyond a few dozen new processes.
#
# Before Linux 4.7, the kernel refused to answer instead, so the dead
# processes were never noticed.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}" "${DIR}/empty"

if ! gcc -pthread "${SCRIPT_DIR}/new_children.c" -o "${DIR}/new_children" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# PRoot reports what it hasn't freed when it exits.
check() {
    for MODE in "" killed; do
        if ! timeout -s KILL 60 "$@" "${DIR}/new_children" ${MODE} > "${DIR}/output" 2>&1 \
        || grep -q Tracee "${DIR}/output"; then
            cat "${DIR}/output"
            rm -rf "${DIR}"
            exit 1
        fi
    done
}

check ${PROOT}

# Nested PRoots crash on some platforms, whatever they run: that's another
# issue.
if ! ${PROOT} ${PROOT} true; then
    rm -rf "${DIR}"
    exit 125
fi

check ${PROOT} ${PROOT}

# Android hides the processes that can't be traced in /proc.  Before Linux
# 4.10, this is the case of the dead ones, which were then taken for
# living ones.  Without any /proc, no process can be seen there, whatever
# the kernel is: PRoot has to use process_vm_readv(2) in both cases, if the
# kernel has it.
#
# PRoot also needs a separate loader to run anything inside another PRoot
# then.  This part can't work on the kernels that don't tell a tracer the
# PID of a new process: PRoot has to look for this process in /proc there.
#
# Never try this on Android.  A nested PRoot doesn't start without /proc
# there, and no program does with Android 8: each of them crashes, then the
# program that handles this crash does too, and so on endlessly.
LOADER=$(dirname "${ROOT_RAW}")/loader/loader
if [ -x "${LOADER}" ]; then
    export PROOT_LOADER="${LOADER}"
fi

if [ ! -x /system/bin/sh ] && ${PROOT} -b "${DIR}/empty:/proc" ${PROOT} true; then
    if "${DIR}/new_children" probe; then
        check ${PROOT} -b "${DIR}/empty:/proc" ${PROOT}
    else
        timeout -s KILL 60 ${PROOT} -b "${DIR}/empty:/proc" ${PROOT} "${DIR}/new_children"
    fi
fi

rm -rf "${DIR}"
