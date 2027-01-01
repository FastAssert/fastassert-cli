package secrets

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/canon"
)

// minValue is the shortest value RedactValues redacts, and the shortest cut fragment.
const minValue = 4

// RedactValues replaces known values (dump's forwarded env: values, by name) in text the server
// influences with <redacted:NAME>. Each value of 4 bytes or more is matched raw, %q-escaped,
// JSON-escaped (canonical and encoding/json), %q-escaped JSON and JSON-pointer-escaped, and in all
// of these forms with its line ends normalised and its end trimmed, every occurrence, longest first, so a value inside or overlapping another leaves no tail. A cut fragment is redacted
// too: a suffix of the text, or of the text before any `"`, that equals a prefix of 4 bytes or
// more of one of those forms (an error message that cut and quoted the value).
//
// Known secret patterns are Redact's, which callers run next. But once a value is replaced,
// Redact no longer recognises a token that held part of it, so when a value is found the tokens
// of the original text are redacted here too (cli#21).
func RedactValues(text string, vals map[string]string) string {
	type form struct{ name, s string }
	var fs []form
	for n, v := range vals {
		if len(v) < minValue {
			continue
		}
		seen := map[string]bool{}
		for _, f := range valueForms(v) {
			if !seen[f] {
				seen[f] = true
				fs = append(fs, form{n, f})
			}
		}
	}
	if len(fs) == 0 || text == "" {
		return text
	}
	sort.Slice(fs, func(i, j int) bool {
		if len(fs[i].s) != len(fs[j].s) {
			return len(fs[i].s) > len(fs[j].s)
		}
		if fs[i].name != fs[j].name {
			return fs[i].name < fs[j].name
		}
		return fs[i].s < fs[j].s
	})
	owner := make([]int32, len(text)) // 0: kept; i+1: covered by labels[i], which starts with fs
	hit := false
	mark := func(i, from, to int) {
		for k := from; k < to; k++ {
			if owner[k] == 0 {
				owner[k] = int32(i + 1) //nolint:gosec // G115: a handful of forms and patterns
			}
		}
		hit = true
	}
	for i, f := range fs {
		marked := 0 // end of what this form already marked, so overlapping hits stay linear
		occurrences(text, f.s, func(at int) {
			mark(i, max(at, marked), at+len(f.s))
			marked = at + len(f.s)
		})
	}
	for i, f := range fs {
		fragments(text, f.s, func(from, to int) { mark(i, from, to) })
	}
	if !hit {
		return text
	}
	labels := make([]string, len(fs), len(fs)+len(patterns)+1)
	for i, f := range fs {
		labels[i] = f.name
	}
	tokens := func(name string, spans [][2]int) {
		for _, x := range spans {
			mark(len(labels), x[0], x[1])
		}
		labels = append(labels, name)
	}
	tokens("cut", cutKeySpans(text))
	for _, p := range patterns {
		tokens(p.name, p.spans(p.redact, text))
	}
	var b strings.Builder
	for i := 0; i < len(text); {
		o := owner[i]
		if o == 0 {
			b.WriteByte(text[i])
			i++
			continue
		}
		for i < len(text) && owner[i] == o {
			i++
		}
		b.WriteString("<redacted:" + labels[o-1] + ">")
	}
	return b.String()
}

// valueForms is v as error messages and JSON print it: raw, %q-escaped, JSON-escaped (canonical
// and encoding/json, which also escapes <, >, & and U+2028/2029) and each JSON form %q-escaped,
// and as a token of a JSON pointer, raw and %q-escaped (cli#19). A value with a CR or trailing
// whitespace (a secret that keeps its file's last newline) also gives the forms of the value as
// canon.NormalizeDescription leaves it.
func valueForms(v string) []string {
	q := func(s string) string { x := strconv.Quote(s); return x[1 : len(x)-1] }
	out := []string{v, q(v)}
	if enc, err := canon.Compact(v); err == nil && len(enc) >= 2 {
		out = append(out, string(enc[1:len(enc)-1]))
	}
	if enc, err := json.Marshal(v); err == nil && len(enc) >= 2 {
		out = append(out, string(enc[1:len(enc)-1]))
	}
	for _, j := range out[2:] {
		out = append(out, q(j))
	}
	if p := escapeToken(v); p != v {
		out = append(out, p, q(p))
	}
	if n := canon.NormalizeDescription(v); n != v && len(n) >= minValue {
		out = append(out, valueForms(n)...) // n is its own normal form: one level
	}
	return out
}

// borders is the KMP failure table of f: borders[k] is the longest proper border of f[:k].
func borders(f string) []int {
	fail := make([]int, len(f)+1)
	for k, b := 2, 0; k <= len(f); k++ {
		for b > 0 && f[b] != f[k-1] {
			b = fail[b]
		}
		if f[b] == f[k-1] {
			b++
		}
		fail[k] = b
	}
	return fail
}

// keyHashAt reports whether text[p:] starts with "…" (raw, or escaped as backslash-u2026) and 64
// lower-case hex digits: the end of a mapped evidence key, where its kept part was cut.
func keyHashAt(text string, p int) bool {
	if text[p] != 0xE2 && text[p] != '\\' {
		return false
	}
	rest, ok := strings.CutPrefix(text[p:], "…")
	if !ok {
		if rest, ok = strings.CutPrefix(text[p:], `\u2026`); !ok {
			return false
		}
	}
	if len(rest) < 64 {
		return false
	}
	for i := range 64 {
		if c := rest[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// occurrences calls hit with the start of every occurrence of f in text, overlapping ones
// included, in order. One KMP pass, linear in len(text)+len(f): restarting a search one byte
// after each hit is O(len(text)*len(f)) on repetitive input (#52).
func occurrences(text, f string, hit func(at int)) {
	if f == "" {
		return
	}
	fail := borders(f)
	state := 0
	for p := 0; p < len(text); p++ {
		for state > 0 && f[state] != text[p] {
			state = fail[state]
		}
		if f[state] == text[p] {
			state++
		}
		if state == len(f) {
			hit(p + 1 - len(f))
			state = fail[state]
		}
	}
}

// fragments calls hit for each cut fragment of f in text: at the end of the text, before each
// `"` and before a mapped evidence key's "…<64 hex>" (cli#128), the longest suffix of what
// precedes it that is a proper prefix of f of minValue bytes or more. One KMP pass, linear in
// len(text)+len(f): the hash check reads at most 70 bytes and only where a "…" or a backslash-u2026 starts.
func fragments(text, f string, hit func(from, to int)) {
	if len(f) <= minValue {
		return
	}
	fail := borders(f)
	state := 0 // longest prefix of f that is a suffix of text[:p]
	for p := 0; ; p++ {
		if p == len(text) || text[p] == '"' || keyHashAt(text, p) {
			if state >= minValue && state < len(f) {
				hit(p-state, p)
			}
		}
		if p == len(text) {
			return
		}
		if state == len(f) {
			state = fail[state]
		}
		for state > 0 && f[state] != text[p] {
			state = fail[state]
		}
		if f[state] == text[p] {
			state++
		}
	}
}
