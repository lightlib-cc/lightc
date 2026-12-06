#!/bin/sh
# lightc — fds 0, 1 and 2 of a set-id program, as CI checks them
#
# A program that exec gives privilege, by its set-user-id or set-group-id
# bit or by file capabilities, gets AT_SECURE 1, and _start then opens each
# of fds 0, 1 and 2 that its caller closed, fd 0 on /dev/full write-only
# and fds 1 and 2 on /dev/null read-only, before main
# (lc_start_standard_fds, arch/<arch>/start.S), so that the program's first
# open gives fd 3 or above. tests/test_standard_fds.c checks that on stacks
# it builds; only a set-id exec gives a real one, which this makes.
#
# It runs build/setid_fds (tests/setid_fds.c) with fds 0 to 2 closed:
#
#   - as it is, where exec gives it no privilege: AT_SECURE must be 0, and
#     the fds still closed at main;
#   - as a copy that exec gives privilege: AT_SECURE must be 1, the fds
#     open on /dev/full and /dev/null at main, and the first open at fd 3
#     or above.
#
# Usage, from a configured tree:
#
#   ninja build/setid_fds
#   sh tests/setid_fds.sh setuid   the copy is owned by root, with the
#                                  set-user-id bit: sudo makes it
#   sh tests/setid_fds.sh setgid   the copy has the set-group-id bit and a
#                                  group of the caller's other than its
#                                  own, which id -Gn lists: no sudo
#
# setgid exits 77, and checks nothing set-id, where the caller is in no
# group but its own. The copies go in build/setid/, which must not be on a
# nosuid mount, where exec ignores the bits: findmnt tells, where it is
# installed. qemu-user ignores the bits too, so CI's aarch64-qemu job runs
# none of this; its x86_64 jobs and its native arm64 one run both modes.
set -eu

# CDPATH= keeps cd from looking up "tests/.." in the caller's CDPATH.
CDPATH= cd -- "$(dirname -- "$0")/.."

prog=build/setid_fds
dir=build/setid
copy=$dir/setid_fds

# fail MESSAGE: says why, removes the copy, and ends the check.
fail() {
    echo "FAIL: $*" >&2
    rm -rf "$dir"
    exit 1
}

# explain STATUS: what setid_fds's exit status STATUS says.
explain() {
    case $1 in
        0) echo "every check held" ;;
        2) echo "it was given no argument, or one it does not know" ;;
        3) echo "AT_SECURE was not 1 for the set-id copy, or not 0 for the program itself" ;;
        1[0-6]|2[0-6]|3[0-6])
            fd=$(($1 / 10 - 1))
            case $(($1 % 10)) in
                0) echo "fd $fd was closed at main" ;;
                1) echo "fd $fd was close-on-exec" ;;
                2) echo "fd $fd was not open $([ "$fd" -eq 0 ] && echo write-only || echo read-only)" ;;
                3) echo "statx of fd $fd failed" ;;
                4) echo "fd $fd was not a character device" ;;
                5) echo "fd $fd was not $([ "$fd" -eq 0 ] && echo "/dev/full, 1:7" || echo "/dev/null, 1:3")" ;;
                6) echo "$([ "$fd" -eq 0 ] && echo "a read of fd 0" || echo "a write to fd $fd") did not fail with EBADF" ;;
            esac ;;
        40) echo "its first open failed" ;;
        41) echo "its first open gave fd 0, 1 or 2" ;;
        50|51|52) echo "fd $(($1 - 50)) was open at main, though its caller closed it and exec gave no privilege" ;;
        53) echo "its first open did not give fd 0" ;;
        127) echo "_start ended it before main, as it could not make fds 0 to 2 safe, or the shell found no program to run" ;;
        *) echo "an exit status setid_fds does not give" ;;
    esac
}

# run_closed PROGRAM ARGUMENT: sets status to PROGRAM's exit status, run
# with ARGUMENT and fds 0, 1 and 2 closed.
run_closed() {
    status=0
    sh -c 'exec "$0" "$1" <&- >&- 2>&-' "$1" "$2" || status=$?
}

mode=${1:-}
case $mode in
    setuid|setgid) ;;
    *) echo "usage: sh tests/setid_fds.sh setuid|setgid" >&2; exit 2 ;;
esac
[ -x "$prog" ] || fail "no $prog: build it with ninja build/setid_fds"

run_closed "$prog" plain
[ "$status" -eq 0 ] || fail "$prog plain, run with fds 0 to 2 closed, exited with status $status: $(explain "$status")"
echo "ok: with no privilege from exec, fds 0 to 2 stay closed at main and the first open gives fd 0"

rm -rf "$dir"
mkdir -p "$dir"
if command -v findmnt >/dev/null 2>&1; then
    options=$(findmnt -n -o OPTIONS -T "$dir") || fail "findmnt cannot tell the mount of $dir"
    case ",$options," in
        *,nosuid,*) fail "$dir is on a nosuid mount ($options), where exec ignores the set-id bits" ;;
    esac
else
    echo "no findmnt: cannot tell whether $dir is on a nosuid mount"
fi
cp "$prog" "$copy"

case $mode in
    setuid)
        # A copy owned by root gives root no privilege it lacks, so exec
        # would give it AT_SECURE 0.
        [ "$(id -u)" -ne 0 ] || fail "run setuid as a user other than root, which a copy owned by root gives privilege"
        # chown clears the set-id bits, so the chmod comes after it.
        sudo chown root "$copy"
        sudo chmod 4755 "$copy"
        [ -u "$copy" ] || fail "$copy has no set-user-id bit after chmod 4755"
        how="owned by root with the set-user-id bit"
        ;;
    setgid)
        group=
        own=$(id -g)
        for g in $(id -G); do
            if [ "$g" != "$own" ]; then
                group=$g
                break
            fi
        done
        if [ -z "$group" ]; then
            rm -rf "$dir"
            echo "SKIP: $(id -un) is in no group but its own, so no set-group-id copy can give it privilege"
            exit 77
        fi
        chgrp "$group" "$copy"
        chmod 2755 "$copy"
        [ -g "$copy" ] || fail "$copy has no set-group-id bit after chmod 2755"
        how="with the set-group-id bit and group $group"
        ;;
esac

run_closed "$copy" secure
rm -rf "$dir"
[ "$status" -eq 0 ] || fail "a copy of $prog $how, run with fds 0 to 2 closed, exited with status $status: $(explain "$status")"
echo "ok: a copy $how, run with fds 0 to 2 closed, has AT_SECURE 1, fd 0 on /dev/full and fds 1 and 2 on /dev/null at main, and its first open gives fd 3 or above"
