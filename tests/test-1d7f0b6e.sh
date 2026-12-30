if [ -z "$(which mcookie)" ] || [ -z "$(which stat)" ] || [ -z "$(which mv)" ] || [ -z "$(which cp)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of read-only files and directories are relaxed
# for the syscalls that need it.  They were restored by path, but this
# path leads nowhere after rename(2), or to another file: what was renamed
# stayed writable, and a program that replaced a read-only file got the
# mode of this one, so it couldn't be executed.

DIR=${TMPDIR:?}/$(mcookie)
mkdir "${DIR}"

set +e
RESULT=$(${PROOT} -0 sh -c '
cd "$1" || exit 1

echo 1 > file; chmod 444 file; mv file moved_file
mkdir dir other; chmod 555 dir; mv dir moved_dir
mkdir dir; chmod 555 dir; mv dir other/moved_dir

# This keeps its name, it may be a multi-call binary.
echo 2 > true; chmod 440 true
cp "$(which true)" new; chmod 755 new; mv -f new true
./true; echo "program $?"
' sh "${DIR}" 2>&1)
MODES=$(cd "${DIR}" && stat -c %a moved_file moved_dir other/moved_dir true | tr '\n' ' ')
set -e

chmod 755 "${DIR}/moved_dir" "${DIR}/other/moved_dir"
rm -rf "${DIR}"

if [ "${RESULT}" != "program 0" ] || [ "${MODES}" != "444 555 555 755 " ]; then
    echo "${RESULT}"
    echo "${MODES}"
    exit 1
fi

exit 0
