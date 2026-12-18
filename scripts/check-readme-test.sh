#!/bin/sh
# Hostile cases for check-readme.sh (cli#23, cli#105): each README below must be refused for the
# reason named, and the README text the CLI's --help supports must be accepted. The short README
# snippets run with CHECK_README_FULL=0 (no whole-README rules); the real README and copies of it
# run with the whole-README rules on.
# shellcheck disable=SC2016,SC1003 # backticks and backslashes here are README text, not shell
set -eu
cd "$(dirname "$0")/.."
tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-readme-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
fails=0
unset CHECK_README_FULL # a value from the caller must not switch the whole-README rules off here
# refused: name, README file, the error text that must be printed (so no case passes for another
# reason), and CHECK_README_FULL, left unset when not given so the checker's own default is what
# runs. An argument, not VAR=x before the call: sh keeps an assignment made before a function call
# after it returns.
refused() {
	if (if [ $# -ge 4 ]; then CHECK_README_FULL="$4"; export CHECK_README_FULL; else unset CHECK_README_FULL; fi
		README="$2" sh scripts/check-readme.sh) > "$tmp/out" 2>&1; then
		echo "FAIL  $1: accepted"; fails=$((fails + 1))
	elif grep -qF -- "$3" "$tmp/out"; then
		echo "PASS  $1: $(grep -m1 -F -- "$3" "$tmp/out")"
	else
		cat "$tmp/out"; echo "FAIL  $1: refused, but not with: $3"; fails=$((fails + 1))
	fi
}
refuse() { # name, README text, expected error text
	printf '%s\n' "$2" > "$tmp/README.md"
	refused "$1" "$tmp/README.md" "$3" 0
}
accept() { # name, README text
	printf '%s\n' "$2" > "$tmp/README.md"
	if CHECK_README_FULL=0 README="$tmp/README.md" sh scripts/check-readme.sh > "$tmp/out" 2>&1; then
		echo "PASS  $1"
	else
		cat "$tmp/out"; echo "FAIL  $1: refused"; fails=$((fails + 1))
	fi
}
refuse "unknown command" '`npx fastassert frobnicate`' 'names the command "frobnicate"'
refuse "top-level flag" '`npx fastassert --ci`' 'names the command "--ci"'
refuse "json on audit" '`npx fastassert audit --json`' 'uses --json with "audit"'
refuse "flag of another command" '`npx fastassert lock --cmd x`' 'uses --cmd with "lock"'
refuse "flag on a continuation line" "$(printf '%s\n' '```' 'npx fastassert audit \' '  --json' '```')" 'uses --json with "audit"'
refuse "capitalised command" '`npx fastassert Audit`' 'names the command "Audit"'
refuse "unknown flag on audit" '`npx fastassert audit --nope`' 'uses --nope with "audit"'
refuse "misspelt command" '`npx fastassert adit`' 'names the command "adit"'
refuse "flag only in another command's prose" '`npx fastassert dump --update`' 'uses --update with "dump"'
refuse "help of an unknown command" '`npx fastassert help adit`' 'names the command "help adit"'
refuse "help with a flag for a command" '`npx fastassert help --ci`' 'names the command "help --ci"'
refuse "flag after help" '`npx fastassert help audit --ci`' 'uses --ci with "help"'
refuse "top-level short flag" '`npx fastassert -f json`' 'names the command "-f"'
accept "flags from --help" "$(printf '%s\n' '```' 'npx fastassert audit --ci --base x' 'fastassert audit -f json --color never' 'fastassert dump --cmd "node x.js" --startup-timeout 30s' '```')"
accept "help forms" '`fastassert help audit`, `fastassert help`, `fastassert --help`, `fastassert -h` and `fastassert lock --help`'
accept "version --json" '`fastassert version --json`'
# The parse itself, against a stub binary whose help mentions flags outside the flag column.
cat > "$tmp/stub" <<'EOF'
#!/bin/sh
case "$*" in
--help) printf '%s\n' 'stub' '' 'Commands:' '  audit  run it' '  help   print help' '' 'Get started:' '  extra  not a command' ;;
'audit --help') printf '%s\n' 'Usage:' '  --prose is not a flag' '' 'Flags:' '  --ci        the gate; see' '              --cont for more' '  --x <v>     text naming --mention' '  -h, --help  print this help' '' 'Examples:' '  --late' ;;
*) exit 2 ;;
esac
EOF
chmod +x "$tmp/stub"
CHECK_README_BIN="$tmp/stub"; export CHECK_README_BIN
accept "stub: flags in the flag column" '`fastassert audit --ci --x 1 --help`'
refuse "stub: flag on a continuation line" '`fastassert audit --cont`' 'uses --cont with "audit"'
refuse "stub: flag inside a description" '`fastassert audit --mention`' 'uses --mention with "audit"'
refuse "stub: flag in the usage prose" '`fastassert audit --prose`' 'uses --prose with "audit"'
refuse "stub: flag after the flags section" '`fastassert audit --late`' 'uses --late with "audit"'
refuse "stub: word outside the Commands section" '`fastassert extra`' 'names the command "extra"'
unset CHECK_README_BIN
refuse "broken reference link" "$(printf '%s\n' 'See [x].' '' '[x]: docs/nope.md')" 'broken link docs/nope.md'
refuse "banned word" 'FastAssert is a scanner.' 'says "scanner"'
refuse "allowlist phrase" 'an enforceable allowlist' 'says "enforceable allow-?list"'
refuse "broken link" '[x](docs/nope.md)' 'broken link docs/nope.md'
refuse "too long" "$(i=0; while [ $i -lt 121 ]; do echo x; i=$((i + 1)); done)" 'README has 121 lines; the limit is 120'
# 121 lines, the last with no newline: wc -l would count 120.
i=0; while [ $i -lt 120 ]; do echo x; i=$((i + 1)); done > "$tmp/long.md"; printf x >> "$tmp/long.md"
refused "too long, no final newline" "$tmp/long.md" 'README has 121 lines; the limit is 120' 0
# Whole-README rules (#3), on copies of the real README with one thing taken out or put back. The
# copies live in $tmp, so their relative links resolve from the repo root, as the real README's do.
CHECK_README_DIR=.; export CHECK_README_DIR
grep -v 'mcp\.fastassert\.ai/docs' README.md > "$tmp/nodocs.md"
refused "README without the guide link" "$tmp/nodocs.md" 'README does not link https://mcp.fastassert.ai/docs'
sed 's/`approvers`, //; s/, `approvers`//' README.md > "$tmp/noapprovers.md"
refused "README without the approvers key" "$tmp/noapprovers.md" 'README does not name the config key `approvers`'
{ cat README.md; printf '%s\n' '' '- `0`: no finding.' '- `4`: refused for safety.'; } > "$tmp/exitlist.md"
refused "README with an exit-code list" "$tmp/exitlist.md" "README lists exit codes; each command's --help is the list"
{ cat README.md; printf '%s\n' '' '* 0: no finding.'; } > "$tmp/exitstar.md"
refused "README with a plain starred exit code" "$tmp/exitstar.md" "README lists exit codes; each command's --help is the list"
{ cat README.md; printf '%s\n' '' '| Code | Meaning |' '| --- | --- |' '| `1` | findings |'; } > "$tmp/exittable.md"
refused "README with an exit-code table" "$tmp/exittable.md" "README lists exit codes; each command's --help is the list"
sed 's#https://mcp\.fastassert\.ai/docs#https://mcp.fastassert.ai/docs-old#g' README.md > "$tmp/docsold.md"
refused "README linking a page past the guide" "$tmp/docsold.md" "README links mcp.fastassert.ai/docs-old; the guide's links are"
{ sed 's/`approvers`, //' README.md; printf '%s\n' '' 'Set `approvers` for strict mode.'; } > "$tmp/approverselsewhere.md"
refused "README naming approvers outside the key list" "$tmp/approverselsewhere.md" 'README does not name the config key `approvers`'
refused "CHECK_README_FULL that is not 0 or 1" README.md 'CHECK_README_FULL must be 0 or 1, not "true"' true
grep -v 'mcp\.fastassert\.ai' README.md > "$tmp/noguide.md"
refused "README with no guide link at all" "$tmp/noguide.md" 'README does not link https://mcp.fastassert.ai/docs'
{ cat README.md; printf '%s\n' '' '- **0**: no finding.'; } > "$tmp/exitbold.md"
refused "README with a bold exit code" "$tmp/exitbold.md" "README lists exit codes; each command's --help is the list"
for u in 'https://mcp.fastassert.ai/docs.html' 'https://mcp.fastassert.ai/docs/nope' 'https://mcp.fastassert.ai/docs#nope'; do
	{ cat README.md; printf '%s\n' '' "See $u."; } > "$tmp/guidebad.md"
	refused "README linking $u" "$tmp/guidebad.md" "README links ${u#https://}; the guide's links are"
done
unset CHECK_README_DIR # from here on, links resolve from each README's own folder
printf '%s\n' '[the checker](scripts/check-readme.sh)' > "$tmp/README.md"
refused "relative link from another folder" "$tmp/README.md" 'broken link scripts/check-readme.sh' 0
# Ordinary text the whole-README rules must not catch.
{ cat README.md; printf '%s\n' '' '- 1 test per role.' '- 2 jobs: surface and audit.' 'The [CI part](https://mcp.fastassert.ai/docs#ci), and [tuning](https://mcp.fastassert.ai/docs#tune).'; } > "$tmp/ordinary.md"
if CHECK_README_DIR=. README="$tmp/ordinary.md" sh scripts/check-readme.sh > "$tmp/out" 2>&1; then echo "PASS  README with ordinary numbered bullets and guide anchors"; else cat "$tmp/out"; echo "FAIL  README with ordinary numbered bullets and guide anchors: refused"; fails=$((fails + 1)); fi
if CHECK_README_FULL=0 README=npm/fastassert/README.md sh scripts/check-readme.sh > "$tmp/out" 2>&1; then echo "PASS  npm/fastassert/README.md accepted"; else cat "$tmp/out"; echo "FAIL  npm/fastassert/README.md refused"; fails=$((fails + 1)); fi
# The real README passes.
if sh scripts/check-readme.sh > "$tmp/out" 2>&1; then echo "PASS  README.md accepted"; else cat "$tmp/out"; echo "FAIL  README.md refused"; fails=$((fails + 1)); fi
# In a CI log that renders colour (cli#109): help stays plain, so the README still reads it.
if GITHUB_ACTIONS=true CI=true sh scripts/check-readme.sh > "$tmp/out" 2>&1; then echo "PASS  README.md accepted under GITHUB_ACTIONS=true CI=true"; else cat "$tmp/out"; echo "FAIL  README.md refused under GITHUB_ACTIONS=true CI=true"; fails=$((fails + 1)); fi
[ "$fails" -eq 0 ]
