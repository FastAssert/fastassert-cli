package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// ellipsis is U+2026, the marker's separator (cli#39: <prefix>…sha256:<hex>).
const ellipsis = "\u2026"

// Mark returns s, a raw value, with every token at a raw boundary (the one Holds uses) replaced by
// <prefix>…sha256:<hex>, where hex is the full sha256 of the removed bytes, so a value hidden
// in the lockfile still diffs when it changes. Spans of all patterns are found on the original
// string and merged where they overlap or touch, so a token inside another (or inside a PEM
// block) leaves no raw byte and every hash covers raw bytes, never a marker.
func Mark(s string) string { return MarkCut(s, false) }

// MarkCut is Mark that, when cut is set, also treats s as cut short by a length limit: the
// trailing run of [A-Za-z0-9_-] from its earliest pattern prefix at a token boundary to the end
// is removed too, and a merged span that holds it is written <prefix>…cut, with no hash (a hash
// of a few random bytes can be guessed). The caller records a digest of the whole value instead.
func MarkCut(s string, cut bool) string {
	out, _, _ := MarkLimit(s, cut, -1)
	return out
}

// MarkLimit is MarkCut that also keeps the result to at most limit bytes when limit >= 0: a
// marker that would cross the limit is dropped whole, never cut part way, and plain text is cut
// on a rune boundary. tail reports that a cut tail was marked, truncated that the result was
// cut; either way the caller must keep a digest of the original, which no longer shows in it.
func MarkLimit(s string, cut bool, limit int) (out string, tail, truncated bool) {
	var spans [][2]int
	for _, p := range patterns {
		spans = append(spans, p.spans(p.mark, s)...)
	}
	tailAt := -1
	if cut {
		if at, ok := tailSpan(s); ok {
			tailAt = at
			spans = append(spans, [2]int{at, len(s)})
		}
	}
	if len(spans) == 0 && (limit < 0 || len(s) <= limit) {
		return s, false, false
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	var merged [][2]int
	for _, x := range spans {
		if n := len(merged); n > 0 && x[0] <= merged[n-1][1] {
			merged[n-1][1] = max(merged[n-1][1], x[1])
			continue
		}
		merged = append(merged, x)
	}
	var b strings.Builder
	// put writes piece whole, or, when it would cross the limit, as much plain text as fits (a
	// marker not at all) and reports false.
	put := func(piece string, plain bool) bool {
		if limit < 0 || b.Len()+len(piece) <= limit {
			b.WriteString(piece)
			return true
		}
		if plain {
			n := limit - b.Len()
			for n > 0 && !utf8.RuneStart(piece[n]) {
				n--
			}
			// A cut inside a run of token bytes could leave a new token ("AKIA"+16 upper of a
			// longer upper run): drop the cut run whole.
			if isTokenByte(piece[n]) {
				for n > 0 && isTokenByte(piece[n-1]) {
					n--
				}
			}
			b.WriteString(piece[:n])
		}
		truncated = true
		return false
	}
	last := 0
	for _, x := range merged {
		if !put(s[last:x[0]], true) {
			return b.String(), tail, true
		}
		span := s[x[0]:x[1]]
		var m string
		// A span that reaches the end of a cut value is a cut tail too: a PEM block cut before
		// its END line holds the known header and a few key bytes, which a hash would not hide.
		if cut && x[1] == len(s) || tailAt >= 0 && x[0] <= tailAt && tailAt < x[1] {
			tail = true
			m = longestPrefix(span) + ellipsis + "cut"
		} else {
			h := sha256.Sum256([]byte(span))
			m = longestPrefix(span) + ellipsis + "sha256:" + hex.EncodeToString(h[:])
		}
		if !put(m, false) {
			return b.String(), tail, true
		}
		last = x[1]
	}
	put(s[last:], true)
	return b.String(), tail, truncated
}

// markerRE matches what Mark leaves for a token. A cut token's marker ("…cut") is not one: a plain
// word that starts like a token gives it too.
var markerRE = func() *regexp.Regexp {
	quoted := make([]string, len(prefixes))
	for i, p := range prefixes {
		quoted[i] = regexp.QuoteMeta(p)
	}
	return regexp.MustCompile("(?:" + strings.Join(quoted, "|") + ")" + ellipsis + "sha256:[0-9a-f]{64}")
}()

// HoldsMarker reports whether s holds the marker of a known token, so a rule can report a token it
// never sees (MCP01.secrets.known-token).
func HoldsMarker(s string) bool {
	return strings.Contains(s, ellipsis+"sha256:") && markerRE.MatchString(s)
}

// longestPrefix is the longest of the patterns' fixed prefixes that span starts with, or "".
func longestPrefix(span string) string {
	best := ""
	for _, p := range prefixes {
		if len(p) > len(best) && strings.HasPrefix(span, p) {
			best = p
		}
	}
	return best
}

func isTokenByte(c byte) bool { return isAlnum(c) || c == '_' || c == '-' }

// tailSpan returns where the cut token at the end of s starts: the earliest pattern prefix at a
// token boundary within the trailing run of [A-Za-z0-9_-], or one of dottedPrefixes within the run
// that goes on across at most maxDots dots. No window: keys of any length count.
func tailSpan(s string) (int, bool) { return tailSpanAt(s, atBoundary) }

// tailSpanAt is tailSpan with the boundary test given: atBoundary for raw values, atPrintBoundary
// for printed text, where an escape may itself be escaped once more.
func tailSpanAt(s string, at func(string, int) bool) (int, bool) {
	from := len(s)
	for from > 0 && isTokenByte(s[from-1]) {
		from--
	}
	dotted := from
	for dots := 0; dotted > 0; dotted-- {
		if s[dotted-1] == '.' {
			if dots++; dots > maxDots {
				break
			}
		} else if !isTokenByte(s[dotted-1]) {
			break
		}
	}
	for i := dotted; i < from; i++ {
		for _, p := range dottedPrefixes {
			if strings.HasPrefix(s[i:], p) && at(s, i) {
				return i, true
			}
		}
	}
	for i := from; i < len(s); i++ {
		if !at(s, i) {
			continue
		}
		for _, p := range prefixes {
			if strings.HasPrefix(s[i:], p) {
				return i, true
			}
		}
	}
	return 0, false
}
