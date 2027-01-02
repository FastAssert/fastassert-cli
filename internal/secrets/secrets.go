// Package secrets holds the closed list of high-confidence known-secret patterns (RE2, no
// entropy matcher yet: cli#71). Mark replaces each match with <prefix>…sha256:<hex> for the
// redaction pass (report.RedactRun, cli#39); Find and Holds report where a secret is and which
// pattern matched, never the value, so lock --update can refuse one left in a name or key
// (L16); Redact cleans printed text.
package secrets

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Match is one string that holds a known secret pattern. Pointer is the RFC 6901 JSON pointer
// of that string ("" for the value passed to Find). When InKey is true the secret is in an
// object key: Pointer then names the object holding that key, so no pointer ever spells it, and
// nothing under that key is walked.
type Match struct {
	Pointer, Pattern string
	InKey            bool
}

type pattern struct {
	name string
	re   *regexp.Regexp // Find and Holds, on raw strings; submatch 1 is the token
	// mark is re for Mark, on raw strings: the same boundary, and for a PEM header it spans the
	// whole block.
	mark *regexp.Regexp
	// redact is mark for Redact, on printed text: its boundary also accepts the raw boundary's
	// escapes once escaped again into a location (printLead).
	redact *regexp.Regexp
	// trail: the token must not be followed by a letter or digit. Checked by hand on the
	// original string, never consumed by the regexp, so a separator after a rejected token (an
	// allow-listed example, say) still serves as the next token's leading boundary.
	trail bool
	// hints are literals of which every token of the pattern contains at least one; a string
	// with none of them is not scanned (a 32 MiB surface is mostly text that holds no key).
	hints []string
	// upper: the token must hold an upper-case letter, so a lower-case slug that starts like one
	// ("glpat-migration-guide-2026") is not a token. About 1 in 33,000 random 20-character tokens has none.
	upper bool
}

// Leading boundary: the token does not continue a word, so "agh" + "p_..." is not a token. It
// consumes the text before the token, which is never part of an earlier match: no pattern
// consumes anything after its token. Besides a non-alphanumeric byte, an escape counts, since
// its last character is a letter or digit: a Go escape (\n, \x00, \u200b; %q prints a control or
// format rune that way), a JSON pointer escape (~0, ~1, and ~00, ~01 for a raw "~0" or "~1"),
// a percent escape (%2F, %23) and a terminal control sequence (a colour code). One constant serves
// Holds, Find, Mark and atBoundary, so the identity refusal refuses whatever Mark hides (cli#72).
const lead = `(?:^|` + boundary + `)`

// boundary is lead without the start of the string: what may end right before a token.
const boundary = `[^A-Za-z0-9]|` + goEsc + `|` + ptrEsc + `|` + ansiEsc

const (
	goEsc  = `\\[abfnrtv"\\]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}`
	ptrEsc = `~0[01]|~[01]|%[0-9A-Fa-f]{2}`
	// ansiEsc is a terminal control sequence (CSI: ESC [ 32 m), with ESC raw or written as an escape.
	ansiEsc = `(?:\x1b|\\x1[bB]|\\u001[bB]|\\U0000001[bB])\[[0-9;:?]{0,64}[A-Za-z]`
	// ptrEscEsc is ptrEsc escaped once more by a location escaper (~ to ~0, % to %25), as a
	// finding location escapes a raw key (poisonrule escKey, escToken; canon escapeToken).
	ptrEscEsc = `~00[01]|%25[0-9A-Fa-f]{2}`
)

// printLead is lead for Redact, on printed text: a raw key that Holds refuses may reach it
// escaped once into a location, where get%3D<token> reads get%253D<token> (security review of
// cli#72). Redact may hide more than Holds refuses; never less.
const printLead = `(?:^|` + boundary + `|` + ptrEscEsc + `)`

// maxBoundary is the longest text boundary matches: a \U escape (10 bytes), "[", 64 parameter bytes
// and a letter.
const maxBoundary = 76

// boundaryEnd matches a boundary at the end of a string; printBoundaryEnd also an escape
// escaped once more (printLead's ptrEscEsc).
var (
	boundaryEnd      = regexp.MustCompile(`(?:` + boundary + `)$`)
	printBoundaryEnd = regexp.MustCompile(`(?:` + boundary + `|` + ptrEscEsc + `)$`)
)

const (
	pemBegin = `-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`
	pemEnd   = `-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----`
)

func token(name, tok string, hints []string, trail bool) pattern {
	raw := regexp.MustCompile(lead + "(" + tok + ")")
	return pattern{name, raw, raw, regexp.MustCompile(printLead + "(" + tok + ")"), trail, hints, false}
}

func withUpper(p pattern) pattern {
	p.upper = true
	return p
}

// patterns is the closed list, checked in order; the first that matches names the string.
// Anthropic precedes OpenAI because both start with "sk-".
var patterns = []pattern{
	// ghs_<app id>_<JWT>: GitHub's installation tokens since 2026 (Actions' GITHUB_TOKEN too). Apart from
	// the fixed-length forms: in one regexp its open-ended runs make each of their matches read to the
	// end of the run (TestTokenStartsAreLinear).
	token("github-token", `ghs_[A-Za-z0-9]{1,20}_eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, []string{"ghs_"}, false),
	token("github-token", `(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}`, []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, false),
	token("aws-access-key-id", `(?:AKIA|ASIA)[A-Z0-9]{16}`, []string{"AKIA", "ASIA"}, true),
	token("slack-token", `xox[abprs]-[A-Za-z0-9-]{10,}`, []string{"xox"}, false),
	token("anthropic-key", `sk-ant-[A-Za-z0-9_-]{32,}`, []string{"sk-ant-"}, false),
	// OpenAI keys carry "T3BlbkFJ" (base64 of "OpenAI") between two random runs; project keys
	// also have a fixed sk-proj- prefix, which is specific enough with a long tail.
	token("openai-key", `sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{40,}`, []string{"sk-"}, false),
	token("google-api-key", `AIza[0-9A-Za-z_-]{35}`, []string{"AIza"}, false),
	token("stripe-live-key", `(?:sk|rk)_live_[0-9A-Za-z]{24,}`, []string{"_live_"}, false),
	// Find reports the header; Redact removes the header through the END line (raw or with
	// escaped newlines), or to the end of the text when there is none.
	{"private-key", regexp.MustCompile("(" + pemBegin + ")"), pemSpan, pemSpan, false, []string{"-----BEGIN "}, false},
	token("npm-token", `npm_[A-Za-z0-9]{36}`, []string{"npm_"}, true),
	withUpper(token("gitlab-token", `glpat-[A-Za-z0-9_-]{20,}(?:(?:\.[0-9a-z]{2})?\.[0-9a-z]{9})?`, []string{"glpat-"}, false)),
	token("huggingface-token", `hf_[A-Za-z0-9]{34}`, []string{"hf_"}, true),
	token("sendgrid-key", `SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, []string{"SG."}, false),
}

// pemSpan spans a PEM private key from its header through the END line (raw or with escaped
// newlines), or to the end of the text when there is none.
var pemSpan = regexp.MustCompile("(" + pemBegin + `(?s:.*?)(?:` + pemEnd + `|$))`)

// allowed holds vendors' published example keys, which are documentation, not secrets.
// Sources: AWS IAM User Guide, "Manage access keys for IAM users" (AKIAIOSFODNN7EXAMPLE), and
// the AWS CLI/SDK configuration guides (AKIAI44QH8DHBEXAMPLE).
var allowed = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE": true,
	"AKIAI44QH8DHBEXAMPLE": true,
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// spans returns the [start, end) offsets in s of re's tokens (submatch 1) that count: not allow-listed,
// for a trail pattern not followed by a letter or digit, and for an upper pattern holding an
// upper-case letter. One pass, linear in len(s).
func (p pattern) spans(re *regexp.Regexp, s string) [][2]int {
	for _, h := range p.hints {
		if strings.Contains(s, h) {
			return p.scan(re, s)
		}
	}
	return nil
}

// scan is spans without the hint prefilter.
func (p pattern) scan(re *regexp.Regexp, s string) [][2]int {
	var out [][2]int
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[2], m[3]
		if p.trail && end < len(s) && isAlnum(s[end]) {
			continue
		}
		if allowed[s[start:end]] || p.upper && !strings.ContainsAny(s[start:end], "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			continue
		}
		out = append(out, [2]int{start, end})
	}
	return out
}

// Holds reports whether s holds a known secret pattern, and which: the first pattern with a
// token in s that counts.
func Holds(s string) (pattern string, ok bool) {
	for _, p := range patterns {
		if len(p.spans(p.re, s)) > 0 {
			return p.name, true
		}
	}
	return "", false
}

// Redact returns s with every token that Holds would report replaced by <redacted:PATTERN>,
// for printing text (an error message, say) that may quote untrusted strings raw or with %q.
// It also takes an escape sequence before a token as a boundary, and removes a PEM private
// key from its header through its END line. Redact may remove more than Holds reports; it
// never removes less.
func Redact(s string) string {
	s = redactCutKeys(s)
	for _, p := range patterns {
		sp := p.spans(p.redact, s)
		if len(sp) == 0 {
			continue
		}
		var b strings.Builder
		last := 0
		for _, x := range sp {
			b.WriteString(s[last:x[0]])
			b.WriteString("<redacted:" + p.name + ">")
			last = x[1]
		}
		b.WriteString(s[last:])
		s = b.String()
	}
	return s
}

// cutKeyHash matches the suffix of a mapped evidence key (surface.EvidenceKey: <kept>…<hex
// sha256>), with the ellipsis raw or escaped as text output writes it.
var cutKeyHash = regexp.MustCompile(`(?:\x{2026}|\\u2026)[0-9a-f]{64}`)

// redactCutKeys replaces each of cutKeySpans with <redacted:cut>.
func redactCutKeys(s string) string {
	spans := cutKeySpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, x := range spans {
		b.WriteString(s[last:x[0]])
		b.WriteString("<redacted:cut>")
		last = x[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// cutKeySpans returns the [start, end) offsets of each cut token at the end of a mapped evidence
// key's kept part: the cut leaves no whole token for the patterns, so without this its first part
// would print raw (cli#128).
func cutKeySpans(s string) [][2]int {
	if !strings.Contains(s, "\u2026") && !strings.Contains(s, `\u2026`) {
		return nil
	}
	var out [][2]int
	last := 0
	for _, m := range cutKeyHash.FindAllStringIndex(s, -1) {
		if at, ok := tailSpanAt(s[:m[0]], atPrintBoundary); ok && at >= last {
			out = append(out, [2]int{at, m[0]})
			last = m[0]
		}
	}
	return out
}

// prefixes are the fixed starts of the patterns' tokens. A cut inside "-----BEGIN …" stops at
// the header's space (tailSpanAt), which holds no key bytes; Holds sees a whole block.
var prefixes = [...]string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "sk-ant-", "xox",
	"AKIA", "ASIA", "AIza", "sk_live_", "rk_live_", "-----BEGIN",
	"npm_", "glpat-", "hf_", "SG.",
}

// dottedPrefixes are the prefixes of the tokens that hold dots, and maxDots the most dots one has:
// glpat-<payload>.<version>.<check>, SG.<id>.<secret> and ghs_<app id>_<JWT>.
var dottedPrefixes = [...]string{"glpat-", "SG.", "ghs_"}

const maxDots = 2

// prefixWindow is longer than every fixed-length token (a fine-grained GitHub token is 93
// bytes), so a token of fixed length that starts before it is whole and Holds sees it.
const prefixWindow = 100

// atPrintBoundary is atBoundary for printed text: printLead's boundary, which also takes an
// escape escaped once more (~000, ~001, %25XX; all within maxBoundary).
func atPrintBoundary(s string, i int) bool {
	if i == 0 || !isAlnum(s[i-1]) {
		return true
	}
	return mayEndEscape(s[:i]) && printBoundaryEnd.MatchString(s[max(0, i-maxBoundary):i])
}

// atBoundary reports whether a token may start at s[i]: at the start, or after a boundary as the
// patterns' lead has it (derived from the same constant, so they cannot drift).
//
// It is called at every byte of a long token run (Mark's cut tail), so it decides the common
// cases without the regexp: after a byte that is not a letter or digit it is a boundary, and
// after a letter or digit it can only be the end of an escape, which mayEndEscape rules out
// cheaply. TestAtBoundaryMatchesPattern holds it to the regexp.
func atBoundary(s string, i int) bool {
	if i == 0 || !isAlnum(s[i-1]) {
		return true
	}
	return mayEndEscape(s[:i]) && boundaryEnd.MatchString(s[max(0, i-maxBoundary):i])
}

// mayEndEscape is the cheap test before the boundary regexps: false only when s, which ends in a
// letter or digit, ends in no escape. Every goEsc, ptrEsc and ptrEscEsc is at most 10 bytes and
// holds a backslash, ~ or %; an ansiEsc ends in "[", at most 64 parameter bytes and a letter.
func mayEndEscape(s string) bool {
	if strings.ContainsAny(s[max(0, len(s)-10):], `\~%`) {
		return true
	}
	i := len(s) - 1
	if s[i] <= '9' { // a digit, in a long run of them: not read back at each one
		return false
	}
	for n := 0; n < 64 && i > 0 && strings.IndexByte("0123456789;:?", s[i-1]) >= 0; n++ {
		i--
	}
	return i > 0 && s[i-1] == '['
}

// HoldsPrefix reports whether one of the patterns' fixed prefixes starts at a token boundary
// (atBoundary: the start of s, or after what the patterns' lead accepts) within the last 100
// bytes of s: what may be left of a token that a length limit cut off. It names no pattern
// and, like Holds, never returns the value.
func HoldsPrefix(s string) bool {
	from := max(0, len(s)-prefixWindow)
	for _, p := range prefixes {
		for i := from; i < len(s); {
			j := strings.Index(s[i:], p)
			if j < 0 {
				break
			}
			at := i + j
			if atBoundary(s, at) {
				return true
			}
			i = at + 1
		}
	}
	return false
}

// EndsInCutToken reports whether s ends in a token cut short: a pattern prefix at a token
// boundary whose token bytes run to the end of s (tailSpan), however far back it starts. It is
// for a cut string that is the only copy of what it was cut from (an invalid tool name's mapped
// evidence key, cli#128), where a variable-length token (an OpenAI key) may start far back.
func EndsInCutToken(s string) bool {
	_, ok := tailSpan(s)
	return ok
}

// DropCutToken returns s, text a length limit has cut, without the start of a token at its end
// (tailSpan): the rest of that token is gone, so Redact cannot recognise it in printed text. It
// adds nothing, so RedactValues still finds a forwarded value the limit cut.
func DropCutToken(s string) string {
	if at, ok := tailSpan(s); ok {
		return s[:at]
	}
	return s
}

// Find walks v (as decoded by encoding/json or canon: maps, slices, strings, numbers, bools,
// nil) and returns one Match per string that holds a known secret, keys included, in walk
// order with object keys sorted. Other types are ignored.
func Find(v any) []Match {
	var out []Match
	walk(v, "", &out)
	return out
}

func escapeToken(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func walk(v any, ptr string, out *[]Match) {
	switch t := v.(type) {
	case string:
		if name, ok := Holds(t); ok {
			*out = append(*out, Match{Pointer: ptr, Pattern: name})
		}
	case []any:
		for i, e := range t {
			walk(e, ptr+"/"+strconv.Itoa(i), out)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if name, ok := Holds(k); ok {
				*out = append(*out, Match{Pointer: ptr, Pattern: name, InKey: true})
				continue
			}
			walk(t[k], ptr+"/"+escapeToken(k), out)
		}
	}
}
