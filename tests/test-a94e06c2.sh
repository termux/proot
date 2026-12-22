if [ -z "$(which timeout)" ] || [ -z "$(which yes)" ] || [ -z "$(which head)" ] || [ -z "$(which true)" ]; then
    exit 125;
fi

# PRoot keeps the read end of a pipe open for a while.  It uses SIGALRM to
# close it when all its tracees are blocked, as "yes" is once "head" has
# exited.  A nested PRoot didn't get this signal while it was waiting for
# its tracees.
STATUS=125
for VARIABLE in PROOT_VERBOSE=0 PROOT_NO_SECCOMP=1; do
    # Nested PRoots crash on some platforms, whatever they run: that's
    # another issue.
    if env ${VARIABLE} ${PROOT} ${PROOT} true; then
        timeout -s KILL 30 env ${VARIABLE} ${PROOT} ${PROOT} sh -c 'yes | head -n 1'
        STATUS=0
    fi
done
exit ${STATUS}
