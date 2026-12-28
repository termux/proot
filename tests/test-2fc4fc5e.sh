if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which timeout)" ] || [ -z "$(which grep)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of the files a syscall names are relaxed until
# it is done.  When a read-only file was replaced right after PRoot had
# looked at its mode, this mode was "restored" on the new file, which
# kept it: a program that replaced a read-only file couldn't be executed.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/replace_read_only.c" -o "${DIR}/replace_read_only" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

if ! (cd "${DIR}" && timeout -s KILL 60 ${PROOT} -0 ./replace_read_only > output 2>&1) \
|| ! grep -q '^ok$' "${DIR}/output"; then
    cat "${DIR}/output"
    rm -rf "${DIR}"
    exit 1
fi

rm -rf "${DIR}"
