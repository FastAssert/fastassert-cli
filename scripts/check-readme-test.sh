#!/bin/sh
# Hostile cases for check-readme.sh (cli#23, cli#105): each README below must be refused, and the
# README text the CLI's --help supports must be accepted.
# shellcheck disable=SC2016,SC1003 # backticks and backslashes here are README text, not shell
set -eu
cd "$(dirname "$0")/.."
tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-readme-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
fails=0
refuse() { # name, README text
	printf '%s\n' "$2" > "$tmp/README.md"
	if README="$tmp/README.md" sh scripts/check-readme.sh > "$tmp/out" 2>&1; then
		echo "FAIL  $1: accepted"; fails=$((fails + 1))
	else
		echo "PASS  $1: $(grep -m1 check-readme: "$tmp/out")"
	fi
}
accept() { # name, README text
	printf '%s\n' "$2" > "$tmp/README.md"
	if README="$tmp/README.md" sh scripts/check-readme.sh > "$tmp/out" 2>&1; then
		echo "PASS  $1"
	else
		cat "$tmp/out"; echo "FAIL  $1: refused"; fails=$((fails + 1))
	fi
}
refuse "unknown command" '`npx fastassert frobnicate`'
refuse "top-level flag" '`npx fastassert --ci`'
refuse "json on audit" '`npx fastassert audit --json`'
refuse "flag of another command" '`npx fastassert lock --cmd x`'
refuse "flag on a continuation line" "$(printf '%s\n' '```' 'npx fastassert audit \' '  --json' '```')"
refuse "capitalised command" '`npx fastassert Audit`'
refuse "unknown flag on audit" '`npx fastassert audit --nope`'
refuse "misspelt command" '`npx fastassert adit`'
refuse "flag only in another command's prose" '`npx fastassert dump --update`'
refuse "help of an unknown command" '`npx fastassert help adit`'
refuse "help with a flag for a command" '`npx fastassert help --ci`'
refuse "flag after help" '`npx fastassert help audit --ci`'
refuse "top-level short flag" '`npx fastassert -f json`'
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
refuse "stub: flag on a continuation line" '`fastassert audit --cont`'
refuse "stub: flag inside a description" '`fastassert audit --mention`'
refuse "stub: flag in the usage prose" '`fastassert audit --prose`'
refuse "stub: flag after the flags section" '`fastassert audit --late`'
refuse "stub: word outside the Commands section" '`fastassert extra`'
unset CHECK_README_BIN
refuse "broken reference link" "$(printf '%s\n' 'See [x].' '' '[x]: docs/nope.md')"
refuse "banned word" 'FastAssert is a scanner.'
refuse "allowlist phrase" 'an enforceable allowlist'
refuse "broken link" '[x](docs/nope.md)'
refuse "too long" "$(i=0; while [ $i -lt 121 ]; do echo x; i=$((i + 1)); done)"
# 121 lines, the last with no newline: wc -l would count 120.
i=0; while [ $i -lt 120 ]; do echo x; i=$((i + 1)); done > "$tmp/long.md"; printf x >> "$tmp/long.md"
if README="$tmp/long.md" sh scripts/check-readme.sh > "$tmp/out" 2>&1; then echo "FAIL  too long, no final newline: accepted"; fails=$((fails + 1)); else echo "PASS  too long, no final newline"; fi
# The real README passes.
if sh scripts/check-readme.sh > "$tmp/out" 2>&1; then echo "PASS  README.md accepted"; else cat "$tmp/out"; echo "FAIL  README.md refused"; fails=$((fails + 1)); fi
# In a CI log that renders colour (cli#109): help stays plain, so the README still reads it.
if GITHUB_ACTIONS=true CI=true sh scripts/check-readme.sh > "$tmp/out" 2>&1; then echo "PASS  README.md accepted under GITHUB_ACTIONS=true CI=true"; else cat "$tmp/out"; echo "FAIL  README.md refused under GITHUB_ACTIONS=true CI=true"; fails=$((fails + 1)); fi
[ "$fails" -eq 0 ]
