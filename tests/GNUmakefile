DIR    = $(dir $(abspath $(firstword $(MAKEFILE_LIST))))
ROOTFS = $(DIR)/rootfs
PROOT  = $(DIR)/../src/proot
CC     = gcc
PROOT_RAW = $(PROOT)

# The temporary files of the tests, of the tools they run and of PRoot
# itself all go there, so that the suite writes nothing outside of the
# repository.  The path is canonical: tests compare paths below it with
# those the kernel reports.
TMP_DIR := $(or $(realpath $(DIR)),$(error can't resolve $(DIR)))/tmp
$(shell mkdir -p $(TMP_DIR))
export TMPDIR = $(TMP_DIR)
export PROOT_TMP_DIR = $(TMP_DIR)

# gdb would otherwise compile its Python modules in the system directory
# they lie in, when the suite runs as root.
export PYTHONDONTWRITEBYTECODE = 1

CHECK_TESTS = $(patsubst %,check-%, $(wildcard test-*.sh) $(wildcard test-*.c))

.PHONY: check clean_failure check_failure setup check-%

check: | clean_failure check_failure

memcheck: PROOT_RAW := $(PROOT)
memcheck: PROOT := $(shell which valgrind) -q --error-exitcode=1 $(PROOT)
memcheck: check

clean_failure:
	@rm -f failure

check_failure: $(CHECK_TESTS)
	@bash -c '! test -e failure'

check-%.sh: %.sh setup
	$(Q)env ROOT_RAW="$(PROOT_RAW)" PROOT="$(PROOT)" ROOTFS=$(ROOTFS) sh -ex $< $(silently); $(call check,$*)

check-%.c: $(ROOTFS)/bin/% setup
	$(call check_c,$*,$(PROOT) -b /proc -r $(ROOTFS) /bin/$*)

# Special cases.
check-test-bdc90417.c: test-bdc90417
	$(call check_c,$<,$(PROOT) -w . ./$<)

# Not supported anymore.
# check-test-af062114.c: test-af062114
# 	$(call check_c,$<,$(PROOT) -v -1 -q /bin/true -b . -b /lib -b /lib64 -b /proc -r $(ROOTFS) ./$< | grep -- --inhibit-rpath)
# 	$(call check_c,$<,$(PROOT) -v -1 -q /bin/true / ./$< | grep '^./$<') deprecated

check-test-5bed7141.c: test-5bed7141
	$(call check_c,$<,$(PROOT) ./$<)

# The first run renames a directory of the guest rootfs, the second one
# a directory of the host.
check-test-5bed7143.c: test-5bed7143
	$(call check_c,$<,env TMPDIR=/tmp $(PROOT) -r $(ROOTFS) -b . ./$<)
	$(call check_c,$<,$(PROOT) ./$<)

check-test-16573e73.c: test-16573e73
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,$(PROOT) ./$< 1)

check-test-82ba4ba1.c: test-82ba4ba1
	$(call check_c,$<,$(PROOT) -0 ./$<)
	$(call check_c,$<,! $(PROOT) -i 123:456 ./$<)

check-test-kkkkkkkk.c: test-kkkkkkkk
	$(call check_c,$<,$(PROOT) ./$<)

check-test-25069c12.c: test-25069c12
	$(call check_c,$<,$(PROOT) ./$<)

# The execve(2) wrapper of libtermux-exec, that Termux preloads, crashes
# on the NULL argv this test passes.
check-test-25069c13.c: test-25069c13
	$(call check_c,$<,env -u LD_PRELOAD $(PROOT) ./$<)

check-test-1ffc8309.c: test-1ffc8309
	$(call check_c,$<,env PROOT_FORCE_KOMPAT=1 $(PROOT) -k $(shell uname -r) ./$<)

check-test-c5a7a0f0.c: test-c5a7a0f0
	$(call check_c,$<,$(PROOT) -0 ./$<)
	$(call check_c,$<,! $(PROOT) -i 123:456 ./$<)

check-test-a3e68988.c: test-a3e68988
	@which gdb >/dev/null 2>&1 || rm -f $<
	$(call check_c,$<,$(PROOT) gdb -batch -n -return-child-result -ex run ./$<)

check-test-c47aeb7d.c: test-c47aeb7d
	@which gdb >/dev/null 2>&1 || rm -f $<
	$(call check_c,$<,$(PROOT) gdb -batch -n -return-child-result -ex run ./$<)

check-test-fdf487a0.c: test-fdf487a0
	$(call check_c,$<,echo test | $(PROOT) ./$<)

check-test-iiiiiiii.c: test-iiiiiiii
	$(call check_c,$<,echo test | env PROOT_DONT_POLLUTE_ROOTFS=1 $(PROOT) -b $(TMP_DIR):/this_shall_not_exist_outside_proot ./$<)

check-test-9c07fad8.c: test-9c07fad8
	$(call check_c,$<,$(PROOT) ./$<)

check-test-fa205b56.c: test-fa205b56
	$(call check_c,$<,$(PROOT) ./$<)

check-test-f6b33793.c: test-f6b33793
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-7e1d4c2a.c: test-7e1d4c2a
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-2d84c6b1.c: test-2d84c6b1
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-d7c3a91e.c: test-d7c3a91e
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-3c7e5d10.c: test-3c7e5d10
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-4d8f1c63.c: test-4d8f1c63
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-a6d04f3e.c: test-a6d04f3e
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-5b1e90c7.c: test-5b1e90c7
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

check-test-6f0e3b9a.c: test-6f0e3b9a
	$(call check_c,$<,$(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) ./$<)

# If PRoot fails to deliver signals, it may not even end this test.
check-test-e5b91f38.c: test-e5b91f38
	$(call check_c,$<,timeout -s KILL 60 $(PROOT) ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 timeout -s KILL 60 $(PROOT) ./$<)

# Without -0, chroot(2) is permitted to root only.
check-test-4c9e2b17.c: test-4c9e2b17
	$(call check_c,$<,$(PROOT) -0 -b /proc ./$< -0)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) -0 -b /proc ./$< -0)
	$(call check_c,$<,$(PROOT) -b /proc ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) -b /proc ./$<)

check-test-6b2f0d58.c: test-6b2f0d58
	$(call check_c,$<,$(PROOT) -b /proc ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) -b /proc ./$<)

check-test-73e09cd8.c: test-73e09cd8
	$(call check_c,$<,$(PROOT) -0 -b /proc ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) -0 -b /proc ./$<)

check-test-b1d5a7e3.c: test-b1d5a7e3
	$(call check_c,$<,$(PROOT) -b /proc ./$<)
	$(call check_c,$<,env PROOT_NO_SECCOMP=1 $(PROOT) -0 -b /proc ./$<)

# In a guest rootfs, as proot-distro does, and in the host one.
check-test-423b0f9d.c: $(ROOTFS)/bin/test-423b0f9d test-423b0f9d setup
	$(call check_c,test-423b0f9d,$(PROOT) -b /proc -r $(ROOTFS) /bin/test-423b0f9d)
	$(call check_c,test-423b0f9d,env PROOT_NO_SECCOMP=1 $(PROOT) -0 -b /proc -r $(ROOTFS) /bin/test-423b0f9d)
	$(call check_c,test-423b0f9d,$(PROOT) -b /proc ./test-423b0f9d)

check-test-a28246f8.c: $(ROOTFS)/bin/test-a28246f8 test-a28246f8 setup
	$(call check_c,test-a28246f8,$(PROOT) -b /proc -r $(ROOTFS) /bin/test-a28246f8)
	$(call check_c,test-a28246f8,env PROOT_NO_SECCOMP=1 $(PROOT) -0 -b /proc -r $(ROOTFS) /bin/test-a28246f8)
	$(call check_c,test-a28246f8,$(PROOT) -b /proc ./test-a28246f8)

check-test-83a7de63.c: $(ROOTFS)/bin/test-83a7de63 test-83a7de63 setup
	$(call check_c,test-83a7de63,$(PROOT) -b /proc -r $(ROOTFS) /bin/test-83a7de63)
	$(call check_c,test-83a7de63,env PROOT_NO_SECCOMP=1 $(PROOT) -0 -b /proc -r $(ROOTFS) /bin/test-83a7de63)
	$(call check_c,test-83a7de63,$(PROOT) -b /proc ./test-83a7de63)

check-test-8c5d2e7a.c: $(ROOTFS)/bin/test-8c5d2e7a setup | check-host-8c5d2e7a
	$(call check_c,test-8c5d2e7a,$(PROOT) -b /proc -r $(ROOTFS) /bin/test-8c5d2e7a)
	$(call check_c,test-8c5d2e7a,env PROOT_NO_SECCOMP=1 $(PROOT) -b /proc -r $(ROOTFS) /bin/test-8c5d2e7a)

# For systems without static libraries, as Termux.  The host path of the
# socket leads elsewhere in the guest, as it does with a guest rootfs: a
# path that is translated twice is wrong.
.PHONY: check-host-8c5d2e7a
check-host-8c5d2e7a: test-8c5d2e7a setup
	$(call check_c,test-8c5d2e7a,env TMPDIR=$(ROOTFS)/tmp $(PROOT) -b $(TMP_DIR):$(ROOTFS)/tmp -b $(ROOTFS)/bin:$(TMP_DIR) ./test-8c5d2e7a)

# A binding at a name ending with a dot.  The chroot(2) check needs -0.
check-test-6ed19497.c: $(ROOTFS)/bin/test-6ed19497 setup
	$(call check_c,test-6ed19497,$(PROOT) -b /proc -b $(ROOTFS)/bin:/bin. -r $(ROOTFS) /bin/test-6ed19497)
	$(call check_c,test-6ed19497,env PROOT_NO_SECCOMP=1 $(PROOT) -0 -b /proc -b $(ROOTFS)/bin:/bin. -r $(ROOTFS) /bin/test-6ed19497 -0)

check_c = $(Q)if [ -e $< ]; then			\
		$(2) $(silently); $(call check,$(1))	\
	else						\
		echo "  CHECK	$(1) skipped";		\
	fi

check = case "$$?" in					\
		0)   echo "  CHECK	$(1) ok";;	\
		125) echo "  CHECK	$(1) skipped";;	\
		*)   echo "  CHECK	$(1) FAILED";	\
		     touch failure ;;			\
	esac

######################################################################
# Build a clean rootfs

ROOTFS_BIN = $(ROOTFS)/bin/true $(ROOTFS)/bin/false    				 \
       $(ROOTFS)/bin/pwd  $(ROOTFS)/bin/readlink $(ROOTFS)/bin/symlink		 \
       $(ROOTFS)/bin/abs-true $(ROOTFS)/bin/rel-true $(ROOTFS)/bin/echo		 \
       $(ROOTFS)/bin/argv0 $(ROOTFS)/bin/readdir $(ROOTFS)/bin/cat		 \
       $(ROOTFS)/bin/chdir_getcwd $(ROOTFS)/bin/fchdir_getcwd $(ROOTFS)/bin/argv \
       $(ROOTFS)/bin/fork-wait $(ROOTFS)/bin/ptrace $(ROOTFS)/bin/ptrace-2	 \
       $(ROOTFS)/bin/puts_proc_self_exe $(ROOTFS)/bin/exec $(ROOTFS)/bin/exec-m32 \
       $(ROOTFS)/bin/exec-suid $(ROOTFS)/bin/exec-sgid $(ROOTFS)/bin/exec-m32-suid \
       $(ROOTFS)/bin/exec-m32-sgid $(ROOTFS)/bin/getresuid $(ROOTFS)/bin/getresgid \
       $(ROOTFS)/bin/open_nofollow $(ROOTFS)/bin/fchmodat2 \
       $(ROOTFS)/bin/open_tree $(ROOTFS)/bin/fork_regs $(ROOTFS)/bin/statx \
       $(ROOTFS)/bin/statx-m32 $(ROOTFS)/bin/unix_socket $(ROOTFS)/bin/fd_reuse

ROOTFS_DIR = $(ROOTFS)/bin $(ROOTFS)/tmp

$(ROOTFS_BIN): | $(ROOTFS_DIR)

$(ROOTFS_DIR):
	@mkdir -p $@

setup: $(ROOTFS_BIN)

$(ROOTFS)/bin/abs-true:
	$(Q)ln -fs /bin/true $@

$(ROOTFS)/bin/rel-true:
	$(Q)ln -fs ./true $@

$(ROOTFS)/bin/exec-m32: exec.c
	$(Q)$(CC) -m32 -static $^ -o $@ $(silently) || true

$(ROOTFS)/bin/statx-m32: statx.c
	$(Q)$(CC) -m32 -static $^ -o $@ $(silently) || true

$(ROOTFS)/bin/exec-suid: $(ROOTFS)/bin/exec
	$(Q)cp $^     $@ $(silently) || true
	$(Q)chmod u+s $@ $(silently) || true

$(ROOTFS)/bin/exec-sgid: $(ROOTFS)/bin/exec
	$(Q)cp $^ $@      $(silently) || true
	$(Q)chmod g+s $@  $(silently) || true

$(ROOTFS)/bin/exec-m32-suid: $(ROOTFS)/bin/exec-m32
	$(Q)cp $^     $@ $(silently) || true
	$(Q)chmod u+s $@ $(silently) || true

$(ROOTFS)/bin/exec-m32-sgid: $(ROOTFS)/bin/exec-m32
	$(Q)cp $^ $@      $(silently) || true
	$(Q)chmod g+s $@  $(silently) || true

.SECONDARY: $(patsubst %.c,$(ROOTFS)/bin/%, $(wildcard test-*.c))
$(ROOTFS)/bin/%: %.c
	$(Q)$(CC) -static $*.c -o $@ $(silently) || true

# Special cases.
test-bdc90417: test-bdc90417.c
	$(Q)$(CC) $< -o $@ $(silently) || true

# Not supported anymore.
# test-af062114: test-af062114.c
# 	$(Q)$(CC) $< -Wl,-rpath=foo -o $@ $(silently) || true

test-5bed7141: test-5bed7141.c
	$(Q)$(CC) $< -pthread -static -o $@ $(silently) || true

test-16573e73: test-16573e73.c
	$(Q)$(CC) $< -static -o $@ $(silently) || true

test-82ba4ba1: test-82ba4ba1.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-kkkkkkkk: test-kkkkkkkk.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-25069c12: test-25069c12.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-25069c13: test-25069c13.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-5bed7143: test-5bed7143.c
	$(Q)$(CC) $< -static -o $@ $(silently) || true

test-1ffc8309: test-1ffc8309.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-c5a7a0f0: test-c5a7a0f0.c
	$(Q)$(CC) $< -pthread -static -o $@ $(silently) || true

test-a3e68988: test-a3e68988.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-fdf487a0: test-fdf487a0.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-iiiiiiii: test-iiiiiiii.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-9c07fad8: test-9c07fad8.c
	$(Q)$(CC) -fPIE -pie $< -o $@ $(silently) || true

test-fa205b56: test-fa205b56.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-c47aeb7d: test-c47aeb7d.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-f6b33793: test-f6b33793.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-7e1d4c2a: test-7e1d4c2a.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-2d84c6b1: test-2d84c6b1.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-3c7e5d10: test-3c7e5d10.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-4d8f1c63: test-4d8f1c63.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-a6d04f3e: test-a6d04f3e.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-5b1e90c7: test-5b1e90c7.c
	$(Q)$(CC) $< -pthread -o $@ $(silently) || true

test-6f0e3b9a: test-6f0e3b9a.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-d7c3a91e: test-d7c3a91e.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-4c9e2b17: test-4c9e2b17.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-6b2f0d58: test-6b2f0d58.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-73e09cd8: test-73e09cd8.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-b1d5a7e3: test-b1d5a7e3.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-423b0f9d: test-423b0f9d.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-a28246f8: test-a28246f8.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-83a7de63: test-83a7de63.c
	$(Q)$(CC) $< -o $@ $(silently) || true

test-8c5d2e7a: test-8c5d2e7a.c
	$(Q)$(CC) $< -o $@ $(silently) || true

######################################################################
# Beautified output

V = 0
ifeq ($(V), 0)
    quiet = quiet_
    Q     = @
    silently = >/dev/null 2>&1
else
    quiet = 
    Q     = 
    silently = 
endif
