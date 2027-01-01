package secrets

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// hex64 is 64 lower-case hex digits, as a mapped evidence key ends (cli#128).
var hex64 = strings.Repeat("0a", 32)

// escEllipsis is "…" as an ASCII-only quoting writes it: a backslash, then u2026.
const escEllipsis = "\\" + "u2026"

func TestRedactValues(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
		vals           map[string]string
	}{
		{"one value", "token=abcd1234 end", "token=<redacted:TOK> end", map[string]string{"TOK": "abcd1234"}},
		{"every occurrence", "x1234x1234", "x<redacted:A>x<redacted:A>", map[string]string{"A": "1234"}},
		{"short values are left", "abc", "abc", map[string]string{"A": "abc"}},
		{"empty value is left", "abc", "abc", map[string]string{"A": ""}},
		{"substring of another, longest first", "pw=password123 and word",
			"pw=<redacted:LONG> and <redacted:SHORT>", map[string]string{"SHORT": "word", "LONG": "password123"}},
		{"overlap leaves no tail", "SECRETLONGXYZ", "<redacted:A><redacted:B>",
			map[string]string{"A": "SECRETLONG", "B": "LONGXYZ"}},
		{"overlapping occurrences of one value", "ababab", "<redacted:A>", map[string]string{"A": "abab"}},
		{"no values", "plain", "plain", nil},
		{"%q-escaped form", `msg "x` + `ab\"cd\n12` + `y"`, `msg "x<redacted:A>y"`, map[string]string{"A": "ab\"cd\n12"}},
		{"JSON-escaped form", `{"k":"ab\u003ccd\u2028"}`, `{"k":"<redacted:A>"}`, map[string]string{"A": "ab<cd\u2028"}},
		{"%q of the JSON form", `id "\"ab\\\"cd12\""`, `id "\"<redacted:A>\""`, map[string]string{"A": `ab"cd12`}},
		{"cut fragment before a closing quote", `error: "pad abcdef"`, `error: "pad <redacted:A>"`, map[string]string{"A": "abcdefghij"}},
		{"cut fragment at the end of the text", "error: pad abcd", "error: pad <redacted:A>", map[string]string{"A": "abcdefghij"}},
		{"escaped cut fragment", `error: "pad ab\"c"`, `error: "pad <redacted:A>"`, map[string]string{"A": `ab"cdefgh`}},
		{"fragment under 4 bytes is left", `error: "pad abc"`, `error: "pad abc"`, map[string]string{"A": "abcdefghij"}},
		{"fragment mid-text is left", "pad abcd more", "pad abcd more", map[string]string{"A": "abcdefghij"}},
		// cli#128: a mapped evidence key is its cut, "…" and a hex hash, so a cut fragment can
		// end right before the "…", raw or escaped.
		{"cut fragment before a mapped key's hash", "pad abcd…" + hex64, "pad <redacted:A>…" + hex64, map[string]string{"A": "abcdefghij"}},
		{"cut fragment before an escaped mapped key's hash", `"pad abcd` + escEllipsis + hex64 + `"`, `"pad <redacted:A>` + escEllipsis + hex64 + `"`, map[string]string{"A": "abcdefghij"}},
		{"fragment before an ellipsis with no hash is left", "pad abcd…more", "pad abcd…more", map[string]string{"A": "abcdefghij"}},
		// cli#19: a refusal quotes a JSON pointer, where "~" and "/" are escaped.
		{"JSON pointer form", "in /a/p:~1~1u:p~0w@h~1db/b", "in /a/<redacted:A>/b", map[string]string{"A": "p://u:p~w@h/db"}},
		{"%q of the JSON pointer form", `"/a~1b\"c/d"`, `"/<redacted:A>/d"`, map[string]string{"A": `a/b"c`}},
		// cli#19: a secret often holds its file's last newline, which the text around it may not.
		{"value without its last newline", "bad key abcd1234, sorry", "bad key <redacted:A>, sorry", map[string]string{"A": "abcd1234\n"}},
		{"value with its line ends normalised", "k=ab\ncd1234;", "k=<redacted:A>;", map[string]string{"A": "ab\r\ncd1234"}},
		{"trimmed value under 4 bytes is left", "abc and", "abc and", map[string]string{"A": "abc\n\n"}},
		{"fragment before a short hash is left", "pad abcd…" + hex64[:63], "pad abcd…" + hex64[:63], map[string]string{"A": "abcdefghij"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactValues(tc.in, tc.vals); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// redactedLabel is one label of Redact or RedactValues.
var redactedLabel = regexp.MustCompile(`<redacted:[A-Za-z0-9_-]+>`)

// TestRedactValuesInsideToken: a value that is, or overlaps, part of a known token leaves no byte
// of that token, whatever the value (cli#21). Redacting the value alone would split the token, so
// Redact could no longer recognise the rest: MODE=live inside a live Stripe key, say.
func TestRedactValuesInsideToken(t *testing.T) {
	for _, tok := range append(bareTokens(), pemBlock("MIIabc\nDEF+/=")) {
		text := "x " + tok + " y"
		for n := minValue; n <= len(text); n = n*3/2 + 1 {
			for i := 0; i+n <= len(text); i++ {
				v := text[i : i+n]
				got := Redact(RedactValues(text, map[string]string{"V": v}))
				if rest := redactedLabel.ReplaceAllString(got, ""); strings.Trim(rest, "xy ") != "" {
					t.Fatalf("value %q in %.12s…: %d bytes of the token are left", v, tok, len(rest))
				}
			}
		}
	}
}

// The same for a token cut short at the end of a mapped evidence key (cli#128).
func TestRedactValuesInsideCutKey(t *testing.T) {
	tok := cat("sk", "_live_", rep("a1B2", 3))
	for _, ell := range []string{"\u2026", escEllipsis} {
		got := Redact(RedactValues("key "+tok+ell+hex64, map[string]string{"MODE": "live"}))
		if want := "key <redacted:cut><redacted:MODE><redacted:cut>" + ell + hex64; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// pieceIn reports a 4-byte-or-longer piece of v that s still holds.
func pieceIn(s, v string) (string, bool) {
	for i := 0; i+4 <= len(v); i++ {
		if strings.Contains(s, v[i:i+4]) {
			return v[i : i+4], true
		}
	}
	return "", false
}

// A value with quotes, backslashes and control bytes, cut at every length and printed the ways
// error messages print it, leaves no 4-byte piece behind.
func TestRedactValuesCutProperty(t *testing.T) {
	r := rand.New(rand.NewSource(13)) //nolint:gosec // G404: deterministic test input
	const alpha = "QZWKXJVM\"\\\n\t<>&é"
	for range 50 {
		var b strings.Builder
		for range 8 + r.Intn(24) {
			c := r.Intn(len(alpha))
			if alpha[c] >= 0x80 {
				b.WriteString("é")
				continue
			}
			b.WriteByte(alpha[c])
		}
		v := b.String()
		jv, _ := json.Marshal(v)
		for n := 0; n <= len(v); n++ {
			if n < len(v) && !utf8.RuneStart(v[n]) {
				continue // mcpclient cuts at a rune boundary
			}
			part := v[:n]
			// A raw JSON id cut the way mcpclient cuts it, then quoted: the cut lands at the same
			// place in the JSON text as in the value.
			jp, _ := json.Marshal(part)
			jcut := string(jp[:len(jp)-1])
			for _, text := range []string{
				fmt.Sprintf("server error: %q", "pad "+part),
				"pad " + part,
				fmt.Sprintf("id %q", jcut),
				fmt.Sprintf("full %q and %s", v, jv),
			} {
				got := RedactValues(text, map[string]string{"V": v})
				if p, ok := pieceIn(got, v); ok {
					t.Fatalf("value %q cut at %d: piece %q left in %q (from %q)", v, n, p, got, text)
				}
			}
		}
	}
}

// The forms are found in linear time: a long text of quotes against a long value.
func TestRedactValuesLongText(t *testing.T) {
	v := strings.Repeat("a", 4000) + "b"
	s := strings.Repeat(`a"`, 1<<20)
	got := RedactValues(s, map[string]string{"V": v})
	if len(got) != len(s) {
		t.Fatalf("a text with no 4-byte prefix changed: %d bytes", len(got))
	}
}

// #52: a long, repetitive value echoed in a long, repetitive text is redacted in linear time.
// Restarting the search one byte after each hit made this case O(text x value): about 80 s for
// these sizes. One KMP pass takes well under a second, even under -race.
func TestRedactValuesRepetitiveIsLinear(t *testing.T) {
	v := strings.Repeat("a", 1<<20)
	s := strings.Repeat("a", 4<<20)
	t0 := time.Now()
	got := RedactValues(s, map[string]string{"V": v})
	if el := time.Since(t0); el > 10*time.Second {
		t.Fatalf("took %v for a 4 MiB text and a 1 MiB value, want linear time", el)
	}
	if got != "<redacted:V>" {
		t.Fatalf("got %d bytes, want the whole text as one <redacted:V>", len(got))
	}
}
