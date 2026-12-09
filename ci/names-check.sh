#!/bin/sh
# lightc — check that the guides name only what exists
#
# skills/lightc/SKILL.md tells an AI agent how to build a program on
# lightc, and CONTRIBUTING.md tells people and agents how to change it, so
# a name in either that no longer exists sends them the wrong way. This
# reads their code: the text between backticks and the lines of their
# fenced blocks, without the # comments of a shell block. Each word there
# is checked by what it looks like:
#
#   a path            api/index.md, tests/regress/<id>.c: the file or
#                     directory exists, a <...> standing for any name; a
#                     path in the skill is taken from the skill's directory
#                     when it starts with reference/. A file name with no
#                     directory in a fenced block, as prog.c in a command
#                     that compiles an example, is not checked.
#   a header          <lightc/io.h>, also on an #include line of a block:
#                     include/lightc/io.h exists
#   a name of lightc  lc_result, lio_read, lc_assert: api/decls.txt
#                     declares it, or a public header under include/ has it
#   a macro           LIGHTC_TEST_ALLOW_SKIP, LC_ERR_AGAIN: a file under
#                     include/, src/, tests/, ci/ or configure has it
#   a regress id      HEAP-tid-reuse-tls: tests/regress/manifest lists it
#   a suite           test_async: tests/test_async.c exists
#   ninja TARGET...   configure writes a build edge for each target
#   ./configure MODE  configure has the mode
#
# Names of lightc and macros are also found inside a word, as in a line of
# C such as lc_print_line(STDOUT, text, n);. A word with a * or a
# placeholder, such as lc_syscallN, SYS_NAME or LC_HAS_<NAME>, is not
# checked. A file named SKILL.md must also start with the frontmatter of
# an agent skill: a name, which is its directory's, of lowercase letters,
# digits and hyphens, at most 64, and a description of at most 1024
# characters.
#
# Usage: sh ci/names-check.sh [FILE...], by default the two guides. Run it
# from anywhere; it exits 1 on a name that does not exist, and prints each
# one with its file and line.

set -eu
CDPATH= cd -- "$(dirname -- "$0")/.."
LC_ALL=C
export LC_ALL

[ "$#" -gt 0 ] || set -- skills/lightc/SKILL.md CONTRIBUTING.md
[ -f api/decls.txt ] || { echo "names-check: no api/decls.txt" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

failed=0
total=0
tab=$(printf '\t')

# A skill's frontmatter: --- on the first line, name: and description:,
# and --- again.
frontmatter() {
    awk -v dir="$(basename "$(dirname "$1")")" '
    NR == 1 { if ($0 != "---") { print "no frontmatter: the first line is not ---"; bad = 1; exit } next }
    $0 == "---" { closed = 1; exit }
    /^name:/ { name = $0; sub(/^name:[ \t]*/, "", name) }
    /^description:/ { desc = $0; sub(/^description:[ \t]*/, "", desc) }
    END {
        if (bad) exit 1
        if (!closed) { print "the frontmatter has no closing ---"; exit 1 }
        if (name == "") { print "the frontmatter has no name"; exit 1 }
        if (name !~ /^[a-z0-9-]+$/ || length(name) > 64) { print "name " name ": lowercase letters, digits and hyphens, at most 64"; exit 1 }
        if (name != dir) { print "name " name " is not its directory, " dir; exit 1 }
        if (desc == "") { print "the frontmatter has no description"; exit 1 }
        if (length(desc) > 1024) { print "the description is " length(desc) " characters, more than 1024"; exit 1 }
    }' "$1"
}

for file in "$@"; do
    [ -f "$file" ] || { echo "names-check: no $file" >&2; exit 1; }
    base=$(dirname "$file")
    if [ "$(basename "$file")" = SKILL.md ]; then
        if ! why=$(frontmatter "$file"); then
            echo "$file: $why"
            failed=1
        fi
    fi

    # "LINE<TAB>CODE" for each code span and "LINE<TAB>CODE<TAB>F" for each
    # line of a fenced block; an #include line of a block gives its header.
    awk '
    /^```/ { fence = !fence; lang = substr($0, 4); next }
    fence {
        line = $0
        if (line ~ /^[ \t]*#[ \t]*include[ \t]*</) {
            sub(/^[ \t]*#[ \t]*include[ \t]*/, "", line)
            sub(/>.*$/, ">", line)
            print NR "\t" line "\tF"
            next
        }
        if (lang == "sh" || lang == "") {
            sub(/[ \t]#.*$/, "", line)
            if (line ~ /^[ \t]*#/) next
        }
        print NR "\t" line "\tF"
        next
    }
    {
        s = $0
        while (match(s, /`[^`]+`/)) {
            print NR "\t" substr(s, RSTART + 1, RLENGTH - 2)
            s = substr(s, RSTART + RLENGTH)
        }
    }' "$file" > "$work/code"

    # The words of each, one per line, after the kind of check each needs:
    # "KIND<TAB>LINE<TAB>WORD".
    awk -F '\t' '
    function check(kind, w) { print kind "\t" line "\t" w }
    # The names of lightc and the macros inside s, but a placeholder: one
    # that goes on with a letter, a digit, _, * or <.
    function inner(s,    t, name, next_char, prev_char) {
        t = s
        while (match(t, /(lc|lio)_[a-z0-9_]*[a-z0-9]|(LIGHTC|LC)_[A-Z0-9_]*[A-Z0-9]/)) {
            name = substr(t, RSTART, RLENGTH)
            next_char = substr(t, RSTART + RLENGTH, 1)
            prev_char = RSTART > 1 ? substr(t, RSTART - 1, 1) : ""
            t = substr(t, RSTART + RLENGTH)
            if (next_char ~ /[A-Za-z0-9_*<]/ || prev_char ~ /[A-Za-z0-9_]/) continue
            if (name ~ /^(lc|lio)_/) check("name", name); else check("macro", name)
        }
    }
    {
        line = $1
        fenced = $3 == "F"
        n = split($2, w, /[ \t]+/)
        for (i = 1; i <= n; i++) {
            x = w[i]
            gsub(/[,;:()]+$/, "", x)
            gsub(/^[(]+/, "", x)
            if (x == "") continue
            if (x == "ninja") {
                for (j = i + 1; j <= n && w[j] ~ /^[a-z][a-z0-9-]*$/; j++) check("target", w[j])
                i = j - 1
                continue
            }
            if (x == "./configure") {
                if (i < n && w[i + 1] ~ /^[a-z]+$/) { check("mode", w[i + 1]); i++ }
                continue
            }
            if (x ~ /\*/ || x ~ /[a-z]N$/ || x ~ /_NAME$/) continue
            if (x ~ /^<[a-z]+\/[a-z0-9_]+\.h>$/) { check("header", substr(x, 2, length(x) - 2)); continue }
            if (x ~ /^</) continue
            if (x ~ /^-/) continue
            if (x ~ /\// && x ~ /^[A-Za-z0-9_.<>\/-]+$/ && x !~ /^[0-9.]+-/ && x !~ /^https?:/) { check("path", x); continue }
            if (x ~ /\.(c|h|sh|def|md|txt|tsv|ld|in)$/ && x ~ /^[A-Za-z0-9_.-]+$/) { if (!fenced) check("path", x); continue }
            if (x ~ /^(lc|lio)_[a-z0-9_]+$/) { check("name", x); continue }
            if (x ~ /^(LIGHTC|LC)_[A-Z0-9_]+$/) { check("macro", x); continue }
            if (x ~ /^[A-Z]+-[a-z0-9]+(-[a-z0-9]+)*$/) { check("regress", x); continue }
            if (x ~ /^test_[a-z0-9_]+$/) { check("suite", x); continue }
            inner(x)
        }
    }' "$work/code" | sort -u -t "$tab" -k1,1 -k3,3 > "$work/words"

    count=0
    while IFS="$tab" read -r kind line word; do
        count=$((count + 1))
        ok=1
        case "$kind" in
            path)
                case "$word" in reference/*) word="$base/$word" ;; esac
                pattern=$(printf '%s' "$word" | sed 's/<[^>]*>/*/g')
                found=0
                for p in $pattern; do [ -e "$p" ] && found=1; done
                [ "$found" -eq 1 ] || ok=0
                ;;
            header) [ -f "include/$word" ] || ok=0 ;;
            name)   grep -q -E "(^|[^A-Za-z0-9_])$word([^A-Za-z0-9_]|$)" api/decls.txt ||
                        grep -r -q -w -- "$word" include || ok=0 ;;
            macro)  grep -r -q -w -- "$word" include src tests ci configure || ok=0 ;;
            regress) grep -q -E "^$word[ \t]" tests/regress/manifest || ok=0 ;;
            suite)  [ -f "tests/$word.c" ] || ok=0 ;;
            target) grep -q -F "build $word:" configure || ok=0 ;;
            mode)   grep -q -E "^    $word\)" configure || ok=0 ;;
        esac
        if [ "$ok" -eq 0 ]; then
            echo "$file:$line: $kind $word does not exist"
            failed=1
        fi
    done < "$work/words"
    total=$((total + count))
    echo "$file: $count names checked."
done

if [ "$failed" -ne 0 ]; then
    echo "A guide names something that does not exist: fix the name, or the guide."
    exit 1
fi
echo "names-check: all $total names exist."
