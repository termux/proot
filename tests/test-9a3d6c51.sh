if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which timeout)" ] || [ -z "$(which grep)" ]; then
    exit 125;
fi

# The kernel executes the loader of PRoot, hence "/proc/<PID>/auxv" tells
# where this loader lies in memory instead of the program.  It was replaced
# for the programs started by a debugger only: when attached to a running
# one, GDB found neither its position independent code nor its libraries.
# It kept the vectors of the former program too, if this one executed another
# program once the debugger was detached.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

fail() {
    cat "${DIR}/output"
    rm -rf "${DIR}"
    exit 1
}

# Compile the programs as "$1" and "$1-other", with the options "$2".
compile() {
    gcc $2 -g -fPIE -pie "${SCRIPT_DIR}/attached_debugger.c" -o "$1" >/dev/null 2>&1 \
    && gcc $2 -g -fPIE -pie -DOTHER "${SCRIPT_DIR}/attached_debugger.c" -o "$1-other" >/dev/null 2>&1
}

check() {
    for MODE in started forked replaced; do
        timeout -s KILL 60 ${PROOT} "$1" ${MODE} "$1" "$1-other" > "${DIR}/output" 2>&1 || fail
    done
}

if ! compile "${DIR}/native"; then
    rm -rf "${DIR}"
    exit 125
fi
check "${DIR}/native"

# Without argument, this program only fails.
if compile "${DIR}/m32" -m32 && { "${DIR}/m32" >/dev/null 2>&1; [ $? -eq 1 ]; }; then
    check "${DIR}/m32"
fi

# The Yama security module doesn't let GDB access the memory of a program it
# didn't start.
YAMA=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || true)
if [ "${YAMA:-0}" -eq 0 ] && [ -n "$(which gdb)" ] && [ -n "$(which sleep)" ]; then
    cat > "${DIR}/attach.sh" <<'EOF'
"$1/native" program started > "$1/report" &
while [ ! -s "$1/report" ]; do
    sleep 0.1
done
gdb -batch -n -p $! -ex "print answer" < /dev/null
kill -KILL $!
EOF

    env DEBUGINFOD_URLS= timeout -s KILL 60 ${PROOT} sh "${DIR}/attach.sh" "${DIR}" > "${DIR}/output" 2>&1 || true
    grep -q '^$1 = 1234$' "${DIR}/output" || fail
fi

rm -rf "${DIR}"
