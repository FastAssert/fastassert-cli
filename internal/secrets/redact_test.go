package secrets

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
)

// bareTokens holds one bare token per non-PEM pattern, assembled at run time.
func bareTokens() []string {
	return []string{
		cat("gh", "p_", rep("a1B2", 9)),
		cat("github", "_pat_", rep("A1", 11), "_", rep("b2", 29), "c"),
		cat("AK", "IA", rep("Z7", 8)),
		cat("xo", "xb-", "1234567890-abcdefghij"),
		cat("sk", "-ant-", "api03-", rep("Ab3_", 20)),
		cat("sk", "-", rep("aB3", 7), "T3Blbk", "FJ", rep("cD4", 7)),
		cat("sk", "-proj-", rep("aB3-_", 10)),
		cat("AI", "za", rep("Sy", 17), "Q"),
		cat("sk", "_live_", rep("4eC39H", 4)),
		ghAppToken(),
	}
}

// A control or format rune before a token becomes an escape sequence under %q (\n, \t, \x00,
// \u200b), whose last character is a letter or digit; Redact must still see the boundary.
func TestRedactEscaped(t *testing.T) {
	for _, tok := range bareTokens() {
		for _, pre := range []string{"\n", "\t", "\x00", "\u200b", "\u202e", " ", "\\", "\"", "\xff", "\U0001F600", "\a", "\x7f", "\x1b[32m", "\x1b[1;38;5;208m", "\x1b[0K"} {
			s := fmt.Sprintf("name %q here", "zz"+pre+tok+pre)
			if r := Redact(s); strings.Contains(r, tok) {
				t.Errorf("Redact(%s) keeps the token: %s", s, r)
			}
		}
	}
}

func TestRedactPEM(t *testing.T) {
	body := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
	for _, kind := range []string{"", "RSA ", "OPENSSH ", "ENCRYPTED "} {
		begin := cat("-----BEGIN ", kind, "PRIVATE KEY-----")
		end := cat("-----END ", kind, "PRIVATE KEY-----")
		pem := begin + "\n" + body + "\n" + body + "\n" + end + "\n"
		for _, s := range []string{
			"key " + pem + " tail",
			fmt.Sprintf("name %q is invalid", "zz"+pem),
			fmt.Sprintf("%q", begin+"\n"+body), // no END: redacted to the end
		} {
			r := Redact(s)
			for _, part := range []string{begin, body, end, "-----BEGIN", "-----END"} {
				if strings.Contains(r, part) {
					t.Errorf("Redact(%q) = %q keeps %q", s, r, part)
				}
			}
			if !strings.Contains(r, "<redacted:private-key>") {
				t.Errorf("Redact(%q) = %q", s, r)
			}
		}
		// Text after the END line survives.
		if r := Redact("a " + pem + "z"); !strings.HasSuffix(r, "z") || !strings.HasPrefix(r, "a ") {
			t.Errorf("Redact around a PEM block = %q", r)
		}
	}
}

func seeds(t *testing.T) []uint64 {
	s := []uint64{1, 2, 3, 42, 1337}
	if v := os.Getenv("FASTASSERT_SEED"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatalf("FASTASSERT_SEED: %v", err)
		}
		s = append(s, n)
	}
	return s
}

// randomRune returns a rune that is not an ASCII letter or digit (a letter or digit glued to a
// token is, by design, not a boundary), or one invalid UTF-8 byte.
func randomRune(r *rand.Rand) string {
	ranges := [...][2]int32{
		{0, 0x80},           // ASCII
		{0x80, 0x100},       // C1 controls and Latin-1
		{0x2000, 0x2070},    // spaces, zero-width, bidi
		{0, 0x10000},        // the BMP
		{0x10000, 0x110000}, // astral
	}
	for {
		k := r.IntN(len(ranges) + 1)
		if k == len(ranges) {
			return string([]byte{0x80 | byte(r.Uint32()&0x7f)})
		}
		lo, hi := ranges[k][0], ranges[k][1]
		c := lo + r.Int32N(hi-lo)
		if c < 0x80 && strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", c) {
			continue
		}
		return string(c)
	}
}

// Property: a known token embedded after and before random runes never survives
// Redact(fmt.Sprintf("%q", s)).
func TestRedactQuotedProperty(t *testing.T) {
	toks := bareTokens()
	for _, seed := range seeds(t) {
		r := rand.New(rand.NewPCG(seed, seed)) //nolint:gosec // G404: a seeded, reproducible test generator
		for i := 0; i < 2000; i++ {
			tok := toks[r.IntN(len(toks))]
			var b strings.Builder
			for j := r.IntN(4); j > 0; j-- {
				b.WriteString(randomRune(r))
			}
			b.WriteString(randomRune(r))
			b.WriteString(tok)
			for j := r.IntN(3); j > 0; j-- {
				b.WriteString(randomRune(r))
			}
			s := b.String()
			if out := Redact(fmt.Sprintf("%q", s)); strings.Contains(out, tok) {
				t.Fatalf("seed %d case %d: Redact(%%q of %q) = %q keeps the token", seed, i, s, out)
			}
			if out := Redact(s); strings.Contains(out, tok) {
				t.Fatalf("seed %d case %d: Redact(%q) = %q keeps the token", seed, i, s, out)
			}
		}
	}
}

// A JSON pointer spells "/" as "~1", "~" as "~0", and the location escape spells "%" as "%25"
// and "#" as "%23" (poisonrule.escKey): the escape's last character is a digit, and Redact must
// still see the boundary (cli#72).
func TestRedactAfterPointerEscape(t *testing.T) {
	for _, tok := range bareTokens() {
		for _, pre := range []string{"~1", "~0", "~01", "~00", "%25", "%23", "%2F", "%3D"} {
			s := "viewer/t#/inputSchema/properties/" + pre + tok
			if r := Redact(s); strings.Contains(r, tok) {
				t.Errorf("Redact(%s) keeps the token: %s", s, r)
			}
		}
	}
}
