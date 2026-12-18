#!/bin/sh
# Checks README.md against the CLI (cli#23, cli#105). Fails on: an unknown command, a flag its
# command's --help does not list, a broken relative link, a banned phrase, or more than 120 lines.
# For the repo's own README (CHECK_README_FULL=1, the default) also: no link to the full guide, a
# config key list without `approvers`, or an exit-code list (a bullet or table row per code), which
# only each --help keeps (#3). CHECK_README_FULL is 0 or 1; anything else is refused. In every
# README, a link into the guide is /docs, /docs#ci or /docs#tune (the anchors the site keeps), and
# a relative link resolves from the README's own folder, as on GitHub.
# A "command named" is the word after `fastassert` (or `fastassert@<version>`, or a path ending in
# it) on any code line, fenced (yaml too) or inline, checked at every occurrence on the line.
set -eu
cd "$(dirname "$0")/.."
readme="${README:-README.md}"    # README= is for scripts/check-readme-test.sh and the npm README
full="${CHECK_README_FULL:-1}"   # 0: a README that is not the repo's own (snippets, npm/fastassert)
links_from="${CHECK_README_DIR:-$(dirname "$readme")}" # relative links resolve from here (the test sets it for README copies)
case "$full" in 0|1) ;; *) echo "check-readme: CHECK_README_FULL must be 0 or 1, not \"$full\""; exit 1 ;; esac
bin="${CHECK_README_BIN:-}"      # so is CHECK_README_BIN= (a stub binary)
tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-readme.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
fail=0
bad() { echo "check-readme: $readme: $*"; fail=1; }

if [ -z "$bin" ]; then
	go build -o "$tmp/fastassert" ./cmd/fastassert
	bin="$tmp/fastassert"
fi
# NO_COLOR=1 on every call: help is plain off a terminal anyway (B21, cli#109 D2); this keeps
# it plain if that rule ever changes.
# The command list: the first word of each line in the Commands: section of `fastassert --help`.
NO_COLOR=1 "$bin" --help > "$tmp/help" 2>/dev/null || bad "fastassert --help failed"
cmds="$(awk '/^Commands:$/ { f = 1; next } f && /^$/ { f = 0 } f && /^  [a-z]+  / { print $1 }' "$tmp/help" | tr '\n' ' ')"
cmds="${cmds% }"
[ -n "$cmds" ] || bad "cannot read the command list from fastassert --help"

# Each command's flags: lines of the Flags: section of `fastassert <cmd> --help` that start with
# two spaces and a dash ("  --name <v>" or "  -f, --name <v>"). Continuation lines and flags named
# in a description are not flags. `help` takes no flags. flags.all is the union.
: > "$tmp/flags.all"
for c in $cmds; do
	: > "$tmp/flags.$c"
	[ "$c" = help ] && continue
	NO_COLOR=1 "$bin" "$c" --help > "$tmp/help.$c" 2>/dev/null || { bad "fastassert $c --help failed"; continue; }
	awk '/^Flags:$/ { f = 1; next } f && /^$/ { f = 0 }
	     f && /^  -/ { s = substr($0, 3); sub(/^-[a-z], /, "", s); if (match(s, /^--[a-z][a-z-]*/)) print substr(s, 1, RLENGTH) }' \
		"$tmp/help.$c" | sort -u > "$tmp/flags.$c"
	[ -s "$tmp/flags.$c" ] || bad "cannot read the flags from fastassert $c --help"
	cat "$tmp/flags.$c" >> "$tmp/flags.all"
done

# Code text: every fenced line (yaml too) plus inline spans from prose.
# A fenced line ending in a backslash continues on the next line, so the two are joined.
awk '/^```/ { infence=!infence; next }
     infence && /\\$/ { held = held substr($0, 1, length($0) - 1) " "; next }
     infence { print held $0; held = ""; next }
     { s=$0; while (match(s, /`[^`]+`/)) { print substr(s, RSTART+1, RLENGTH-2); s=substr(s, RSTART+RLENGTH) } }' "$readme" > "$tmp/code"

# Every `fastassert <word>` on a line: <word> must be a command, and each --flag after it on that
# line must be in that command's --help. `fastassert` may be quoted, @versioned or a path.
# `fastassert --help` and `fastassert -h` are the only top-level flags; `fastassert help <word>`
# needs <word> to be a command.
awk -v cmds="$cmds" 'BEGIN { n = split(cmds, c, " "); for (i = 1; i <= n; i++) ok[c[i]] = 1 }
	{ for (i = 1; i <= NF; i++) {
		t = $i; gsub(/"/, "", t)
		if (t !~ /(^|\/)fastassert(@[^ ]*)?$/ || i == NF) continue
		w = $(i+1); gsub(/[`"]/, "", w)
		if (w == "--help" || w == "-h") continue
		if (w ~ /^-/) { print "BADCMD " w; continue } # flags need the command word (fastassert --ci exits 2)
		if (w ~ /^@/) continue # a package name: npm i -D fastassert @fastassert/mcp-test
		if (w !~ /^[a-z]+$/) { print "BADCMD " w; continue }
		if (!(w in ok)) { print "BADCMD " w; continue }
		j = i + 2
		if (w == "help" && j <= NF) {
			h = $j; gsub(/[`"]/, "", h)
			if (!(h in ok)) print "BADCMD help " h
			j++
		}
		for (; j <= NF; j++) if ($j ~ /^--[a-z][a-z-]*/) { f = $j; sub(/[^a-z-].*$/, "", f); print "FLAG " w " " f }
	} }' "$tmp/code" | sort -u > "$tmp/pairs"
while read -r kind a b; do
	case "$kind" in
	BADCMD) bad "README names the command \"${a}${b:+ $b}\", which is not one of: $cmds" ;;
	FLAG) grep -qxF -- "$b" "$tmp/flags.$a" || bad "README uses $b with \"$a\", which its --help does not list" ;;
	esac
done < "$tmp/pairs"

# Any other --flag in the README (whole word) must be some command's flag, or on the allowlist.
grep -o -e '--[a-z][a-z-]*' "$readme" | sort -u | while read -r f; do
	case "$f" in --ignore-scripts|--no-save|--omit) continue ;; esac # npm's own flags
	grep -qxF -- "$f" "$tmp/flags.all" || echo "check-readme: $readme: README uses $f, which no command's --help lists"
done > "$tmp/flagbad"
if [ -s "$tmp/flagbad" ]; then cat "$tmp/flagbad"; fail=1; fi

# Relative links must exist.
{ grep -o '](\([^)]*\))' "$readme" | sed 's/^](\(.*\))$/\1/'; sed -n 's/^ \{0,3\}\[[^]]*\]: *\([^ ]*\).*$/\1/p' "$readme"; } | while read -r l; do
	case "$l" in http*|'#'*|mailto:*) continue ;; esac
	[ -e "$links_from/${l%%#*}" ] || echo "check-readme: $readme: broken link $l"
done > "$tmp/linkbad"
if [ -s "$tmp/linkbad" ]; then cat "$tmp/linkbad"; fail=1; fi

for p in scanner "policy compiler" "enforceable allow-?list" "allow list"; do
	if grep -qiE -- "$p" "$readme"; then bad "README says \"$p\""; fi
done

# Links into the guide: the page or one of the anchors the site keeps, nothing else.
grep -oE 'mcp\.fastassert\.ai/docs[^] )>,]*' "$readme" | sed 's/[.:;]*$//' | sort -u | while read -r u; do
	case "$u" in mcp.fastassert.ai/docs | mcp.fastassert.ai/docs#ci | mcp.fastassert.ai/docs#tune) ;;
	*) echo "check-readme: $readme: README links $u; the guide's links are /docs, /docs#ci and /docs#tune" ;; esac
done > "$tmp/guidebad"
if [ -s "$tmp/guidebad" ]; then cat "$tmp/guidebad"; fail=1; fi

# shellcheck disable=SC2016 # the backticks are README text, not shell
if [ "$full" = 1 ]; then
	grep -qE 'https://mcp\.fastassert\.ai/docs' "$readme" || bad "README does not link https://mcp.fastassert.ai/docs"
	grep -qE '^`fastassert\.yaml` is optional\. Keys include [^.]*`approvers`' "$readme" || bad 'README does not name the config key `approvers`'
	if grep -qE '^ {0,3}([-*+]|[0-9]+\.) +(`|\*\*|_)?[0-9](`|\*\*|_)? *:|^ *\| *(`|\*\*|_)?[0-9](`|\*\*|_)? *\|' "$readme"; then bad "README lists exit codes; each command's --help is the list"; fi
fi

n="$(awk 'END { print NR }' "$readme")" # counts a last line with no newline too
[ "$n" -le 120 ] || bad "README has $n lines; the limit is 120"

[ "$fail" -eq 0 ] && echo "check-readme: $readme ok"
exit "$fail"
