#!/bin/sh
# lightc — program header check of built binaries
#
# Reads the program headers (readelf -lW) of every ELF executable and
# shared object it is given or finds, and its section headers (readelf
# -SW), and fails on the ones the kernel would load with a writable and
# executable mapping, an executable stack, or a page that two segments
# need with different protections, and on an executable whose read-only
# data could run as code, or whose words that hold addresses and are only
# read are writable from main on.
#
# An executable fails on
#
#   rwx           a program header other than PT_GNU_STACK that is
#                 writable and executable;
#   no-gnu-stack  no PT_GNU_STACK header: kernels before 5.8 then set
#                 READ_IMPLIES_EXEC, which makes every readable mapping
#                 executable, the heap and the stack among them;
#   exec-stack    a PT_GNU_STACK header with the E flag;
#   tls           a PT_TLS header: lightc gives a program no static TLS,
#                 so its thread_local data would have no storage;
#   page          two PT_LOADs of different flags, as R E and RW, or R
#                 and R E, that touch the same page. The kernel maps each
#                 PT_LOAD over whole pages with MAP_FIXED, so the later one
#                 takes over the page they share and the program faults on
#                 the code or the data in it, or the page has a protection
#                 the other did not ask for. The page is 64 KiB on aarch64:
#                 kernels there use 4, 16 or 64 KiB pages, and 64 KiB is
#                 ld's max page size there. It is 4 KiB on x86_64, its only
#                 page size: the same failure, and the same check at no
#                 extra cost, so a linker script that put .data on the last
#                 page of .rodata fails here;
#   rodata        a section .rodata or .rodata.* in an executable PT_LOAD,
#                 where its bytes, which the program's input may choose,
#                 could run as code. lightc's scripts give the read-only
#                 data a PT_LOAD of its own, only readable;
#   relro         a section .data.rel.ro or .data.rel.ro.*, .got or .got.*,
#                 or .dynamic, the words that hold addresses and are only
#                 read, that is writable from main on, where a write that
#                 a bug lets through could redirect a call. In a static
#                 executable (ET_EXEC) it must be in a PT_LOAD that is not
#                 writable, as lightc.ld and lightc-tiny.ld put it: lightc's
#                 _start makes no page read-only. In a static PIE it may be
#                 in a writable one if the pages that _start_pie makes
#                 read-only before main cover it: those of the PT_GNU_RELRO
#                 header, as src/reloc.c rounds them, on every page size of
#                 the arch, 4 KiB on x86_64 and 4, 16 and 64 KiB on aarch64.
#                 A PIE's RELRO in no PT_LOAD, which _start_pie stops on,
#                 fails too. A program with a PT_INTERP is protected by its
#                 interpreter, which reads PT_GNU_RELRO itself, and is not
#                 held to this rule.
#
# The rodata and relro rules find the sections by the section headers. A
# file without them, as ./configure tiny's strip leaves, is held to the
# layout of lightc's scripts instead: an executable fails rodata without a
# PT_LOAD that is only readable, the read-only data's, and a static PIE
# fails relro unless the pages _start_pie makes read-only cover its
# PT_DYNAMIC, as they do the dynamic section in lightc-pie.ld and
# lightc-tiny-pie.ld. Its ok line says "no section headers".
#
# A shared object fails only on rwx, no-gnu-stack and exec-stack. The
# kernel reads only the program's PT_GNU_STACK, but glibc's ld.so takes a
# shared object with no PT_GNU_STACK, or an executable one, to need an
# executable stack: it makes the stacks executable for one loaded at
# startup, and from glibc 2.41 dlopen refuses one. lc_library_open reads
# no PT_GNU_STACK, so this rule keeps lightc's shared objects right for
# other loaders too. A shared object may have a PT_TLS header: the test
# plugins build/plugins/tls_*.so carry one, to check that lc_library_open
# refuses them. It is not held to the page rule either: a plugin such as
# build/test_plugin.so is linked with the compiler's default linker script,
# for the page size of the ld that linked it, and lc_library_open refuses
# one with two segments of different protections on one page of the
# kernel's. Nor to rodata and relro: lightc builds no shared object but
# those plugins, and their loader, lc_library_open or glibc's ld.so,
# protects their PT_GNU_RELRO itself.
#
# A PIE is an executable, though its ELF type is ET_DYN as a shared
# object's is. It is told apart by a PT_INTERP header, or by DF_1_PIE in
# DT_FLAGS_1 for a static PIE, and gets every executable rule: the kernel
# runs it as a program, and its PT_TLS would get no storage either. lightc
# builds static PIEs, which link with -static-pie and lightc-pie.ld or
# lightc-tiny-pie.ld, in every mode but tiny from 0.2.2, and static
# executables (ET_EXEC) in tiny and where configure is given --no-pie;
# ci/consumer.sh checks that hello built with lightc.pc's Libs, which are
# its libs_pie, is a static PIE, and with its libs_nopie a static
# executable. A PIE with a PT_INTERP was built some other way, and is
# checked as what it is.
#
# A file is checked when it starts with the ELF magic, whatever its name.
# ELF objects (ET_REL) and core files are skipped, and so are archives and
# all other files. A file it cannot read fails, one found in a directory
# too, since it cannot tell what the file is. Each broken rule is a line "FAIL: FILE: RULE: what is
# wrong", and each file that passes is a line "ok: FILE (...)". It exits 1
# after checking every file when any of them failed, and also when it found
# no executable or shared object, so a wrong path cannot pass.
#
# Usage, from any directory: sh ci/elfcheck.sh PATH...
# Each PATH is a file or a directory, which is searched recursively.
# READELF defaults to readelf. GNU readelf reads the ELF files of every
# arch, so an x86_64 readelf checks aarch64 binaries too.

set -eu

READELF=${READELF:-readelf}

# readelf's English output, whatever the locale, and byte semantics for
# sort and awk.
LC_ALL=C
export LC_ALL

[ $# -gt 0 ] || { echo "usage: sh ci/elfcheck.sh PATH..."; exit 1; }
command -v "$READELF" >/dev/null || { echo "FAIL: $READELF not found"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# Prints "TYPE MACHINE" for an ELF file, from its first 20 bytes: e_type
# (rel, exec, dyn, core or the number) and e_machine (x86_64, aarch64 or
# the number). Prints nothing for any other file.
elf_kind() {
    # -tu1 prints each byte in decimal.
    set -- $(od -An -tu1 -N20 -- "$1" 2>/dev/null || true)
    [ $# -eq 20 ] && [ "$1 $2 $3 $4" = "127 69 76 70" ] || return 0
    # Byte 6, EI_DATA, is 2 for big-endian.
    if [ "$6" = 2 ]; then
        type=$((${17} * 256 + ${18})) machine=$((${19} * 256 + ${20}))
    else
        type=$((${18} * 256 + ${17})) machine=$((${20} * 256 + ${19}))
    fi
    case $type in
        1) type=rel ;;
        2) type=exec ;;
        3) type=dyn ;;
        4) type=core ;;
    esac
    case $machine in
        62)  machine=x86_64 ;;
        183) machine=aarch64 ;;
    esac
    echo "$type $machine"
}

# The program headers as lines "TYPE VADDR MEMSZ COMPACT FLAGS", where
# FLAGS is readelf's R, W and E, such as "R E" or "RW", or empty, and
# COMPACT the same without spaces, as "RE", or "-" for none. readelf -lW puts
# one header on a line: Type, Offset, VirtAddr, PhysAddr, FileSiz, MemSiz,
# then the flags in up to two fields, then Align. Offset is the first field
# that starts with 0x, so this reads the fields from it and from the end,
# and the column titles and the "[Requesting program interpreter: ...]"
# line, which have no such field, are skipped.
PHDRS='
/^Program Headers:/ { in_headers = 1; next }
in_headers && NF == 0 { exit }
in_headers {
    i = 1
    while (i <= NF && $i !~ /^0x[0-9a-fA-F]+$/)
        i++
    if (i == 1 || NF < i + 5)
        next
    type = $1
    for (j = 2; j < i; j++)
        type = type "_" $j
    flags = ""
    compact = ""
    for (j = i + 5; j < NF; j++) {
        flags = flags (flags == "" ? "" : " ") $j
        compact = compact $j
    }
    print type, $(i + 1), $(i + 4), (compact == "" ? "-" : compact), flags
}
'

# The sections of the rodata and relro rules, from readelf -SW, as lines
# "RULE NAME ADDR SIZE": those that take memory (flag A) and are not
# empty. readelf -SW puts one on a line: "[Nr]", where Nr may follow a
# space, then Name, Type, Address, Off, Size, ES, Flg, Lk, Inf and Al;
# Flg is missing where a section has no flag.
SECTIONS='
/^ *\[ *[0-9]+\]/ {
    line = $0
    sub(/^ *\[ *[0-9]+\] */, "", line)
    n = split(line, f, " ")
    if (n < 10 || f[7] !~ /A/ || f[5] ~ /^0+$/)
        next
    name = f[1]
    if (name ~ /^\.rodata(\..*)?$/)
        print "rodata", name, "0x" f[3], "0x" f[5]
    else if (name ~ /^\.data\.rel\.ro(\..*)?$/ || name ~ /^\.got(\..*)?$/ || name == ".dynamic")
        print "relro", name, "0x" f[3], "0x" f[5]
}
'

failed_files=0
bad=0

# "1 file", "2 files"
count() {
    if [ "$1" -eq 1 ]; then echo "$1 $2"; else echo "$1 $2s"; fi
}

fail() {
    echo "FAIL: $file: $*"
    bad=1
}

# An address as readelf's 0x0000000000401000 or a number, printed as 0x401000.
hex() {
    printf '0x%x' $(($1))
}

# readelf's flags for COMPACT flags: "R E" for RE.
spaced() {
    case $1 in
        RE) echo "R E" ;;
        E)  echo "E" ;;
        *)  echo "$1" ;;
    esac
}

# The page rule: every PT_LOAD against every later one of other flags.
# $page_loads holds "first:last:vaddr:flags" for each: the first and last
# page it touches, its address and its compact flags.
check_pages() {
    rest_loads=$page_loads
    for x in $page_loads; do
        rest_loads=${rest_loads#* }
        for w in $rest_loads; do
            [ "${x##*:}" != "${w##*:}" ] || continue
            x_first=${x%%:*} x_rest=${x#*:}
            w_first=${w%%:*} w_rest=${w#*:}
            x_last=${x_rest%%:*} w_last=${w_rest%%:*}
            x_rest=${x_rest#*:} w_rest=${w_rest#*:}
            if [ "$x_first" -le "$w_last" ] && [ "$w_first" -le "$x_last" ]; then
                shared=$x_first
                [ "$w_first" -le "$shared" ] || shared=$w_first
                fail "page: the $(spaced "${x_rest#*:}") LOAD at $(hex "${x_rest%%:*}") and the" \
                    "$(spaced "${w_rest#*:}") LOAD at $(hex "${w_rest%%:*}") share the $page_kib KiB" \
                    "page at $(hex $((shared * page)))"
            fi
        done
    done
}

# load_of ADDR: the PT_LOAD of $loads, "vaddr:memsz:flags" each, whose
# memory holds ADDR, in load_vaddr and load_flags; both empty for none.
load_of() {
    load_vaddr= load_flags=
    for l in $loads; do
        l_vaddr=${l%%:*} l_rest=${l#*:}
        if [ $(($1)) -ge $((l_vaddr)) ] && [ $(($1 - l_vaddr)) -lt $((${l_rest%%:*})) ]; then
            load_vaddr=$l_vaddr load_flags=${l_rest#*:}
        fi
    done
}

# relro_pages PAGE: the pages that _start_pie makes read-only with pages of
# PAGE bytes, as lc_start_relocate in src/reloc.c finds them, from
# prot_start to prot_end, both 0 for none. Fails where it stops the
# program, on a PT_GNU_RELRO in no PT_LOAD. From the page of the
# PT_GNU_RELRO's first byte to the start of the page its end is on, or,
# where it reaches the end of its PT_LOAD, to the end of that PT_LOAD's
# last page, unless another PT_LOAD starts on that page.
relro_pages() {
    prot_start=0 prot_end=0
    [ -n "$relro_vaddr" ] && [ $((relro_memsz)) -gt 0 ] || return 0
    r_first=$((relro_vaddr)) r_last=$((relro_vaddr + relro_memsz))
    r_load_end=0 r_next=-1
    for l in $loads; do
        l_vaddr=$((${l%%:*})) l_rest=${l#*:}
        if [ "$l_vaddr" -gt "$r_first" ]; then
            if [ "$r_next" -lt 0 ] || [ "$l_vaddr" -lt "$r_next" ]; then
                r_next=$l_vaddr
            fi
        elif [ $((r_first - l_vaddr)) -lt $((${l_rest%%:*})) ]; then
            r_load_end=$((l_vaddr + ${l_rest%%:*}))
        fi
    done
    [ "$r_load_end" -ne 0 ] || return 1
    r_start=$((r_first / $1 * $1)) r_end=$((r_last / $1 * $1))
    if [ "$r_last" -ge "$r_load_end" ]; then
        r_end=$(((r_load_end + $1 - 1) / $1 * $1))
        if [ "$r_next" -ge 0 ] && [ "$r_next" -lt "$r_end" ]; then
            r_end=$((r_load_end / $1 * $1))
        fi
    fi
    if [ "$r_end" -gt "$r_start" ]; then
        prot_start=$r_start prot_end=$r_end
    fi
}

# relro_covers NAME ADDR SIZE: in a static PIE, whether the pages
# _start_pie makes read-only cover SIZE bytes at ADDR on every page size
# of $relro_page_sizes; if not, adds what is wrong to $relro_bad.
relro_covers() {
    if [ -z "$relro_vaddr" ]; then
        relro_bad="$relro_bad; $1 at $(hex "$2"): in a writable LOAD, and no PT_GNU_RELRO names it"
        return 1
    fi
    for p in $relro_page_sizes; do
        if ! relro_pages "$p"; then
            relro_bad="$relro_bad; $1 at $(hex "$2"): the PT_GNU_RELRO at $(hex "$relro_vaddr")"
            relro_bad="$relro_bad is in no PT_LOAD, so _start_pie stops the program"
            return 1
        fi
        if [ "$prot_end" -eq 0 ]; then
            relro_bad="$relro_bad; $1 at $(hex "$2"): in a writable LOAD, and _start_pie makes"
            relro_bad="$relro_bad no page read-only with $((p / 1024)) KiB pages"
            return 1
        fi
        if [ $(($2)) -lt "$prot_start" ] || [ $(($2 + $3)) -gt "$prot_end" ]; then
            relro_bad="$relro_bad; $1 at $(hex "$2"), $(($3)) bytes: in a writable LOAD, and"
            relro_bad="$relro_bad with $((p / 1024)) KiB pages _start_pie makes only"
            relro_bad="$relro_bad $(hex "$prot_start") to $(hex "$prot_end") read-only"
            return 1
        fi
    done
}

# The rodata and relro rules, for an executable: each section of
# $work/sections against the PT_LOAD that holds it, or, in a file without
# section headers, the layout of lightc's scripts. One FAIL line a rule,
# which names every section that breaks it.
check_sections() {
    rodata_bad= relro_bad=
    if [ "$has_sections" = no ]; then
        case " $loads " in
            *:R\ *) ;;
            *)
                fail "rodata: no section headers to find .rodata by, and no PT_LOAD" \
                    "that is only readable to hold it, as lightc's scripts give one"
                ;;
        esac
        if [ "$what" = "static PIE" ]; then
            if [ -z "$dynamic_vaddr" ]; then
                fail "relro: a static PIE with no PT_DYNAMIC, which _start_pie relocates by"
            elif ! relro_covers "the PT_DYNAMIC" "$dynamic_vaddr" "$dynamic_memsz"; then
                fail "relro: no section headers, and the dynamic section is writable" \
                    "from main on:${relro_bad#;}"
            fi
        fi
        return 0
    fi
    while read -r rule name addr size; do
        load_of "$addr"
        [ -n "$load_flags" ] || continue
        case $rule:$load_flags in
            rodata:*E*)
                rodata_bad="$rodata_bad, $name at $(hex "$addr") in the $(spaced "$load_flags") LOAD at $(hex "$load_vaddr")"
                ;;
            relro:*W*)
                [ "$interp" = no ] || continue
                if [ "$what" = executable ]; then
                    relro_bad="$relro_bad; $name at $(hex "$addr"): in the $(spaced "$load_flags") LOAD"
                    relro_bad="$relro_bad at $(hex "$load_vaddr"), and a static executable's _start makes no page read-only"
                else
                    relro_covers "$name" "$addr" "$size" || true
                fi
                ;;
        esac
    done < "$work/sections"
    if [ -n "$rodata_bad" ]; then
        fail "rodata: read-only data that could run as code:${rodata_bad#,}"
    fi
    if [ -n "$relro_bad" ]; then
        fail "relro: words that hold addresses, writable from main on:${relro_bad#;}"
    fi
}

: > "$work/files"
for path in "$@"; do
    if [ -d "$path" ]; then
        # find names what it could not search, as a directory it may not
        # read, and goes on with the rest.
        if ! find -H "$path" -type f >> "$work/files"; then
            echo "FAIL: $path: find could not search all of it"
            failed_files=$((failed_files + 1))
        fi
    elif [ -f "$path" ]; then
        printf '%s\n' "$path" >> "$work/files"
    else
        echo "FAIL: $path: no such file or directory"
        failed_files=$((failed_files + 1))
    fi
done
sort -u "$work/files" > "$work/sorted"

executables=0 shared_objects=0 objects=0 others=0
while IFS= read -r file; do
    if [ ! -r "$file" ]; then
        echo "FAIL: $file: unreadable: cannot read it, so cannot tell whether it is a binary"
        failed_files=$((failed_files + 1))
        continue
    fi
    kind=$(elf_kind "$file")
    case $kind in
        '')
            others=$((others + 1))
            continue
            ;;
        rel\ *|core\ *)
            objects=$((objects + 1))
            continue
            ;;
        exec\ *|dyn\ *) ;;
        *)
            echo "FAIL: $file: type: ELF type ${kind%% *} is neither ET_EXEC nor ET_DYN"
            failed_files=$((failed_files + 1))
            continue
            ;;
    esac
    type=${kind%% *} machine=${kind#* }

    if ! "$READELF" -lW -- "$file" > "$work/readelf" 2> "$work/readelf.err"; then
        echo "FAIL: $file: readelf: $READELF -lW failed:"
        cat "$work/readelf.err"
        failed_files=$((failed_files + 1))
        continue
    fi
    awk "$PHDRS" "$work/readelf" > "$work/phdrs"
    if ! "$READELF" -SW -- "$file" > "$work/readelf" 2> "$work/readelf.err"; then
        echo "FAIL: $file: readelf: $READELF -SW failed:"
        cat "$work/readelf.err"
        failed_files=$((failed_files + 1))
        continue
    fi
    awk "$SECTIONS" "$work/readelf" > "$work/sections"
    has_sections=no
    ! grep -q '^ *\[ *0\]' "$work/readelf" || has_sections=yes

    what=executable
    if [ "$type" = dyn ]; then
        what="shared object"
        if grep -q '^INTERP ' "$work/phdrs"; then
            what=PIE
        elif "$READELF" -dW -- "$file" 2>/dev/null |
                awk '$2 == "(FLAGS_1)" { for (i = 3; i <= NF; i++) if ($i == "PIE") found = 1 }
                     END { exit !found }'; then
            what="static PIE"
        fi
    fi

    bad=0
    stack=missing
    page_loads= loads= interp=no relro_vaddr= relro_memsz= dynamic_vaddr= dynamic_memsz=
    case $machine in
        x86_64)  page=4096 page_kib=4 relro_page_sizes=4096 ;;
        aarch64) page=65536 page_kib=64 relro_page_sizes="4096 16384 65536" ;;
        *)       page= relro_page_sizes= ;;
    esac
    while read -r ptype vaddr memsz cflags flags; do
        case $ptype in
            LOAD)
                loads="$loads $vaddr:$memsz:$cflags"
                ;;
            INTERP)
                interp=yes
                ;;
            GNU_RELRO)
                [ -n "$relro_vaddr" ] || relro_vaddr=$vaddr relro_memsz=$memsz
                ;;
            DYNAMIC)
                [ -n "$dynamic_vaddr" ] || dynamic_vaddr=$vaddr dynamic_memsz=$memsz
                ;;
        esac
        case $ptype in
            GNU_STACK)
                stack=$flags
                continue
                ;;
        esac
        case $flags in
            *W*E*)
                fail "rwx: the $ptype header at $(hex "$vaddr") is writable" \
                    "and executable ($flags)"
                ;;
        esac
        [ "$what" != "shared object" ] || continue
        case $ptype in
            TLS)
                fail "tls: a PT_TLS header in an executable; lightc gives a program no static TLS"
                ;;
            LOAD)
                case $flags in
                    *W*E*) continue ;;
                esac
                [ -n "$page" ] || continue
                # Pages the segment's memory touches, from vaddr to
                # vaddr + memsz - 1. The shell does the arithmetic: awk
                # may not read hex. A user address has at most 15 hex
                # digits, so it fits in the shell's signed 64 bits.
                case ${vaddr#0x} in
                    [89a-fA-F]???????????????)
                        fail "page: the LOAD at $vaddr is above every user address space"
                        continue
                        ;;
                esac
                first=$((vaddr / page))
                last=$(((vaddr + (memsz > 0 ? memsz - 1 : 0)) / page))
                page_loads="$page_loads $first:$last:$vaddr:$cflags"
                ;;
        esac
    done < "$work/phdrs"

    case $stack in
        missing)
            if [ "$what" = "shared object" ]; then
                fail "no-gnu-stack: no PT_GNU_STACK header, so glibc's ld.so" \
                    "takes it to need an executable stack"
            else
                fail "no-gnu-stack: no PT_GNU_STACK header, so kernels before 5.8" \
                    "make every readable mapping executable (READ_IMPLIES_EXEC)"
            fi
            ;;
        *E*)
            fail "exec-stack: PT_GNU_STACK asks for an executable stack ($stack), want RW"
            ;;
    esac
    if [ "$what" != "shared object" ]; then
        if [ -n "$page" ]; then
            check_pages
            check_sections
        else
            fail "machine: no page size known for ELF machine $machine;" \
                "this checks x86_64 and aarch64"
        fi
        executables=$((executables + 1))
    else
        shared_objects=$((shared_objects + 1))
    fi

    if [ "$bad" -eq 0 ]; then
        if [ "$has_sections" = yes ]; then
            echo "ok: $file ($what, $machine)"
        else
            echo "ok: $file ($what, $machine, no section headers)"
        fi
    else
        failed_files=$((failed_files + 1))
    fi
done < "$work/sorted"

echo "elfcheck: checked $(count "$executables" executable) and $(count "$shared_objects" "shared object");" \
    "skipped $(count "$objects" "ELF object") and $(count "$others" "other file")"
if [ $((executables + shared_objects)) -eq 0 ]; then
    echo "FAIL: no ELF executable or shared object in $*"
    exit 1
fi
if [ "$failed_files" -gt 0 ]; then
    echo "FAIL: $(count "$failed_files" file) did not pass"
    exit 1
fi
