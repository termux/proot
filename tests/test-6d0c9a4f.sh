if [ -z "$(which mcookie)" ] || [ -z "$(which stat)" ] || [ -z "$(which mv)" ] || [ -z "$(which cp)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of the files a syscall names are relaxed until
# it is done.  They were then restored by path, but rename(2) had moved
# the file: a read-only file stayed writable under its new name, and a
# program that replaced a read-only file got the mode of that file, so
# it couldn't be executed.

DIR=${TMPDIR:?}/$(mcookie)
mkdir -p "${DIR}"

set +e
RESULT=$(${PROOT} -0 sh -c '
cd "$1" || exit 1

echo 1 > a; chmod 444 a; mv a b
mkdir c; chmod 555 c; mv c d

# This has to keep its name, it may be a multi-call binary.
echo 2 > true; chmod 444 true
cp "$(which true)" new; chmod 755 new; mv -f new true
./true; echo "program $?"
' sh "${DIR}" 2>&1)
MODES=$(cd "${DIR}" && stat -c %a b d true | tr '\n' ' ')
set -e

chmod 755 "${DIR}/d"
rm -rf "${DIR}"

if [ "${RESULT}" != "program 0" ] || [ "${MODES}" != "444 555 755 " ]; then
    echo "${RESULT}"
    echo "${MODES}"
    exit 1
fi

exit 0
