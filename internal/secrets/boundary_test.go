package secrets

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// Prefixes before a token, raw: boundaries (a token starts after them) and non-boundaries. The
// Go escapes are written with a literal backslash, as %q prints them.
var (
	boundaryPrefixes = []string{"", " ", "/", "=", "\u00e9", "x\n", "x\x00", "x\u200b", "x\U000e0001", "x~0", "x~1", "x~00", "x~01", "x%3D", "x%2f", "x%25",
		`x\n`, `x\t`, `x\\`, `x\"`, `x\x00`, `x\u200b`, `x\U0001F600`}
	// Escaped forms are not raw boundaries: escapers run once, on raw text, and Redact's printed
	// boundary covers that one level (TestRedactAfterOneEscape).
	plainPrefixes = []string{"a", "x0", "x~2", "x~000", "x~001", "x%253D", "x%2525", "x%G1", "x%2", `x\q`, `x\x0`, `x\u20`}
)

// The location escapers that run on raw keys before Redact sees them (poisonrule.escKey,
// poisonrule.escToken, schemarule and canon escapeToken). Each runs once on raw text.
var escapers = map[string]func(string) string{
	"escKey":   strings.NewReplacer("%", "%25", "~", "~0", "/", "~1", "#", "%23").Replace,
	"escToken": strings.NewReplacer("~", "~0", "/", "~1").Replace,
	// %q in an error or gate reason, redacted after formatting.
	"quote": strconv.Quote,
}

func ghTok() string { return cat("gh", "p_", rep("Ab3", 12)) }

// TestHoldsAgreesWithRedact: the identity refusal (Holds) and Mark use one boundary, so a key
// Mark or Redact would hide is refused, not written raw (cli#72: k\n<token>).
func TestHoldsAgreesWithRedact(t *testing.T) {
	tok := ghTok()
	for _, p := range boundaryPrefixes {
		s := p + tok
		if _, ok := Holds(s); !ok {
			t.Errorf("Holds(%q) = false, want the token refused", s)
		}
		if strings.Contains(Redact(s), tok) {
			t.Errorf("Redact(%q) kept the token", s)
		}
		if strings.Contains(Mark(s), tok) {
			t.Errorf("Mark(%q) kept the token", s)
		}
	}
	for _, p := range plainPrefixes {
		if _, ok := Holds(p + tok); ok {
			t.Errorf("Holds(%q) = true: %q is not a boundary", p+tok, p)
		}
	}
}

// TestRedactAfterOneEscape: a token in a raw key stays redacted after the key is escaped into a
// location (security review of cli#72: get%3D<token> printed as get%253D<token>).
func TestRedactAfterOneEscape(t *testing.T) {
	tok := ghTok()
	for name, esc := range escapers {
		for _, p := range boundaryPrefixes {
			if out := Redact(esc(p + tok)); strings.Contains(out, tok) {
				t.Errorf("%s: Redact(%q) kept the token", name, esc(p+tok))
			}
		}
	}
}

// windowPrefixes are longer than atBoundary's 10-byte window: an escape cut by the window
// start, and a multi-byte rune straddling it.
var windowPrefixes = []string{
	strings.Repeat("a", 20) + `x\U0001F600`, strings.Repeat("a", 20) + "\u00e9", strings.Repeat("a", 7) + "\u00e9" + "b",
	strings.Repeat("b", 9) + "~01", "\u4e16\u754c" + "a", strings.Repeat("~", 12) + "1", `aaaaaaa\x00b`,
}

// TestAtBoundaryMatchesPattern: atBoundary (HoldsPrefix, Mark's tail) is derived from the same
// boundary as the patterns, so they cannot drift.
func TestAtBoundaryMatchesPattern(t *testing.T) {
	tok := ghTok()
	for _, p := range append(append(append([]string{}, boundaryPrefixes...), plainPrefixes...), windowPrefixes...) {
		_, holds := Holds(p + tok)
		if got := atBoundary(p+tok, len(p)); got != holds {
			t.Errorf("atBoundary(%q, %d) = %v, Holds = %v", p+tok, len(p), got, holds)
		}
	}
}

// TestTailSpanLongRunIsLinear: a description that ends in a long run of letters (a hostile
// server can send hundreds of 64 KiB ones) is scanned at a few bytes' cost each. atBoundary is
// a regexp, so it must settle a letter run without it (cli#72: 125x slower
// when the regexp ran at every byte).
func TestTailSpanLongRunIsLinear(t *testing.T) {
	s := strings.Repeat("a", 4<<20)
	t0 := time.Now()
	if _, ok := tailSpan(s); ok {
		t.Fatal("a run of letters holds no prefix")
	}
	if el := time.Since(t0); el > time.Second {
		t.Errorf("tailSpan on a 4 MiB run took %v", el)
	}
	// Still found after a long run: the prefix at a boundary deep in the tail.
	tok := ghTok()
	if at, ok := tailSpan(strings.Repeat("a", 1<<20) + "-" + tok[:10]); !ok || at != 1<<20+1 {
		t.Errorf("tailSpan = %d, %v; want %d, true", at, ok, 1<<20+1)
	}
}
