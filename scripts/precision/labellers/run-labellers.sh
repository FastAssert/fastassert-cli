#!/usr/bin/env bash
# Run the Gemini, Grok and Codex blind labellers for cli#21 (held-out samples, Addenda A and C).
# Usage: run-labellers.sh <labellers-dir> <rows> [gemini|grok|codex ...]
#   <rows>  the number of patterns in input.jsonl; each labels.csv must hold exactly that many rows.
# Models (recorded in each labeller's model.txt): GEMINI_MODEL (agy, required), CODEX_MODEL
# (codex, required), GROK_MODEL (cursor-agent, default grok-4.7-high).
# Each labeller runs in a fresh temp copy of its own folder, so it cannot see the other labellers'
# labels.csv. labels.csv, reply.md and model.txt are copied back. Refuses to overwrite an existing
# labels.csv, and refuses an INSTRUCTIONS.md still holding template fields ({{...}}).
# Run in a real terminal, not via `!`.
set -euo pipefail

usage() { echo "usage: $0 <labellers-dir> <rows> [gemini|grok|codex ...]" >&2; exit 2; }
[ $# -ge 2 ] || usage
root=$1
want=$2
shift 2
case "$want" in
  ''|*[!0-9]*|0*) echo "rows must be a positive integer, got '$want'" >&2; exit 2 ;;
esac
[ $# -gt 0 ] || set -- gemini grok codex
root=$(cd "$root" && pwd)
for who in "$@"; do
  case "$who" in
    gemini) [ -n "${GEMINI_MODEL:-}" ] || { echo "set GEMINI_MODEL to the agy model string" >&2; exit 2; } ;;
    codex) [ -n "${CODEX_MODEL:-}" ] || { echo "set CODEX_MODEL to the codex model string" >&2; exit 2; } ;;
    grok) ;;
    *) echo "unknown labeller: $who" >&2; exit 2 ;;
  esac
done

prompt='Read INSTRUCTIONS.md and input.jsonl in this folder and do the task exactly as written. Use only the files in this folder. Judge every pattern yourself: do not write or run a script to label them. Write labels.csv here, then reply as INSTRUCTIONS.md asks.'

failed=0
for who in "$@"; do
  src="$root/$who"
  [ -f "$src/INSTRUCTIONS.md" ] && [ -f "$src/input.jsonl" ] || { echo "$who: missing inputs in $src" >&2; exit 1; }
  [ ! -e "$src/labels.csv" ] || { echo "$who: $src/labels.csv exists; refusing to overwrite" >&2; exit 1; }
  if grep -q '{{' "$src/INSTRUCTIONS.md"; then
    echo "$who: INSTRUCTIONS.md still holds template fields; render it first" >&2
    exit 1
  fi
  work=$(mktemp -d "${TMPDIR:-/tmp}/fa-label-$who.XXXXXX")
  cp "$src/INSTRUCTIONS.md" "$src/input.jsonl" "$work/"
  echo "== $who in $work"
  case "$who" in
    gemini)
      echo "agy model: $GEMINI_MODEL" > "$work/model.txt"
      (cd "$work" && agy --mode accept-edits --add-dir "$work" --model "$GEMINI_MODEL" -p "$prompt") | tee "$work/reply.md" || true ;;
    grok)
      model=${GROK_MODEL:-grok-4.7-high}
      echo "cursor-agent model: $model" > "$work/model.txt"
      (cd "$work" && cursor-agent -p --trust --model "$model" --output-format text "$prompt") | tee "$work/reply.md" || true ;;
    codex)
      echo "codex model: $CODEX_MODEL" > "$work/model.txt"
      (cd "$work" && codex exec --skip-git-repo-check --sandbox workspace-write -m "$CODEX_MODEL" -C "$work" \
        -o "$work/reply.md" "$prompt") || true ;;
  esac
  [ -f "$work/labels.csv" ] || { echo "$who: FAILED, no labels.csv written (left in $work)" >&2; failed=1; continue; }
  rows=$(($(wc -l < "$work/labels.csv") - 1))
  echo "$who: $rows rows (want $want)"
  if [ "$rows" -eq "$want" ]; then
    cp "$work/labels.csv" "$src/"
  else
    echo "$who: wrong row count; kept as labels.csv.wrong-count" >&2
    cp "$work/labels.csv" "$src/labels.csv.wrong-count"
    failed=1
  fi
  cp "$work/model.txt" "$src/"
  [ ! -f "$work/reply.md" ] || cp "$work/reply.md" "$src/"
done
exit $failed
