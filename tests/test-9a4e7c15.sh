if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which mv)" ]; then
    exit 125;
fi

# The loader starts with its stack pointer on the load script.  AArch64
# raises SIGBUS on any access through a stack pointer that isn't aligned
# to 16 bytes, and whether the loader accesses its stack that early
# depends on the compiler: programs couldn't start anymore with a PRoot
# built by GCC, whereas they did with one built by Clang.
#
# This test replaces the loader with a program that only tells whether
# its stack pointer is aligned, so the compiler doesn't matter, nor do
# the emulators that don't check the alignment.

DIR=${TMPDIR:?}/$(mcookie)
mkdir "${DIR}"

cat > "${DIR}/loader.S" <<'EOF'
	.text
	.globl _start
_start:
	mov	x0, sp
	and	x0, x0, #15
	add	x0, x0, #100
	mov	x8, #93		// exit
	svc	#0
EOF

# This is specific to 64-bit ARM.
if ! gcc -nostdlib -static "${DIR}/loader.S" -o "${DIR}/loader" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# Any program will do, it isn't started.  Its path is stored next to the
# load script, so try all the lengths that make a difference.
NAME=p
cp "${DIR}/loader" "${DIR}/${NAME}"

for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
    STATUS=0
    env PROOT_LOADER="${DIR}/loader" ${PROOT} "${DIR}/${NAME}" || STATUS=$?

    if [ ${STATUS} -ne 100 ]; then
        rm -rf "${DIR}"
        exit 1
    fi

    mv "${DIR}/${NAME}" "${DIR}/${NAME}p"
    NAME=${NAME}p
done

rm -rf "${DIR}"
