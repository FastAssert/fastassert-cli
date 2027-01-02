package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func hashHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func ghpToken() string { return cat("gh", "p_", rep("a1B2", 9)) }

func TestMarkFormat(t *testing.T) {
	tok := ghpToken()
	got := Mark("x " + tok + " y")
	want := "x ghp_\u2026sha256:" + hashHex(tok) + " y"
	if got != want {
		t.Fatalf("Mark = %q, want %q", got, want)
	}
	if len(hashHex(tok)) != 64 {
		t.Fatal("hash is not 64 hex digits")
	}
}

func TestMarkEachPattern(t *testing.T) {
	prefix := map[string][]string{
		"github-token":      {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		"aws-access-key-id": {"AKIA", "ASIA"},
		"slack-token":       {"xox"},
		"anthropic-key":     {"sk-ant-"},
		"openai-key":        {"sk-"},
		"google-api-key":    {"AIza"},
		"stripe-live-key":   {"sk_live_", "rk_live_"},
		"private-key":       {"-----BEGIN"},
		"npm-token":         {"npm_"},
		"gitlab-token":      {"glpat-"},
		"huggingface-token": {"hf_"},
		"sendgrid-key":      {"SG."},
	}
	for _, f := range fixtures() {
		for _, s := range f.pos {
			name, _ := Holds(s)
			if name != f.pattern {
				continue // a positive of another pattern's table row
			}
			out := Mark(s)
			if _, ok := Holds(out); ok {
				t.Errorf("%s: Mark(%q) = %q still holds a secret", f.pattern, s, out)
			}
			found := false
			for _, p := range prefix[f.pattern] {
				if strings.Contains(out, p+"\u2026sha256:") {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: Mark(%q) = %q has no marker with the expected prefix", f.pattern, s, out)
			}
		}
	}
}

func pemBlock(body string) string {
	return cat("-----BEGIN RSA PRI", "VATE KEY-----\n", body, "\n-----END RSA PRI", "VATE KEY-----")
}

func TestMarkPEMBlock(t *testing.T) {
	block := pemBlock("MIIEow" + rep("Ab", 30))
	if got, want := Mark("a "+block+" b"), "a -----BEGIN\u2026sha256:"+hashHex(block)+" b"; got != want {
		t.Errorf("raw block: %q, want %q", got, want)
	}
	esc := strings.ReplaceAll(block, "\n", `\n`)
	if got, want := Mark("a "+esc+" b"), "a -----BEGIN\u2026sha256:"+hashHex(esc)+" b"; got != want {
		t.Errorf("escaped block: %q, want %q", got, want)
	}
	open := cat("-----BEGIN PRI", "VATE KEY-----\nMIIE", rep("x", 40))
	if got, want := Mark("a "+open), "a -----BEGIN\u2026sha256:"+hashHex(open); got != want {
		t.Errorf("no END line: %q, want %q", got, want)
	}
	inner := pemBlock("MIIE " + ghpToken() + " tail")
	got := Mark(inner)
	if got != "-----BEGIN\u2026sha256:"+hashHex(inner) {
		t.Errorf("token inside block: %q", got)
	}
	if strings.Count(got, "sha256:") != 1 {
		t.Errorf("token inside block gave %d markers, want 1", strings.Count(got, "sha256:"))
	}
}

func TestMarkOverlap(t *testing.T) {
	s := cat("sk", "-ant-", rep("A", 10), "_", ghpToken(), "-", rep("B", 40))
	out := Mark(s)
	if n := strings.Count(out, "sha256:"); n != 1 {
		t.Fatalf("Mark(%q) = %q: %d markers, want 1", s, out, n)
	}
	for _, leak := range []string{"sk-ant-AAAA", ghpToken(), rep("B", 40)} {
		if strings.Contains(out, leak) {
			t.Errorf("Mark output %q still holds %q", out, leak)
		}
	}
	if out != "sk-ant-\u2026sha256:"+hashHex(s) {
		t.Errorf("Mark = %q: the hash must cover the raw merged span", out)
	}
}

func TestMarkAdjacent(t *testing.T) {
	aws := cat("AK", "IA", rep("Z7", 8))
	out := Mark(ghpToken() + " " + aws)
	want := "ghp_\u2026sha256:" + hashHex(ghpToken()) + " AKIA\u2026sha256:" + hashHex(aws)
	if out != want {
		t.Errorf("Mark = %q, want %q", out, want)
	}
}

func TestMarkAllowListed(t *testing.T) {
	ex := cat("AK", "IA", "IOSFODNN7EXAMPLE")
	if got := Mark("id " + ex); got != "id "+ex {
		t.Errorf("allow-listed example changed: %q", got)
	}
}

func TestMarkDeterministicAndSensitive(t *testing.T) {
	tok := ghpToken()
	if first, again := Mark(tok), Mark(tok); first != again {
		t.Fatal("Mark is not deterministic")
	}
	other := tok[:len(tok)-1] + "Z"
	if Mark(tok) == Mark(other) {
		t.Fatal("a one-byte change gave the same marker")
	}
}

func TestMarkCutTail(t *testing.T) {
	ghp := ghpToken()
	ant := cat("sk", "-ant-", rep("a1B2c3D4", 25))
	for _, c := range []struct {
		in   string
		cut  bool
		want string
	}{
		{cat("text gh", "p_abc"), true, "text ghp_\u2026cut"},
		{"text " + ant, true, "text sk-ant-\u2026cut"},
		{cat("text sk", "-proj-xx"), true, "text sk-\u2026cut"},
		{"text " + ghp, true, "text ghp_\u2026cut"},
		{cat("xyzgh", "p_abc"), true, cat("xyzgh", "p_abc")},
		{cat("text gh", "p_abc"), false, cat("text gh", "p_abc")},
		{cat("foo_gh", "p_abc"), true, "foo_ghp_\u2026cut"},
		{"plain text", true, "plain text"},
		// A PEM block cut before its END line reaches the end: a hash of the known header and a
		// few key bytes could be brute-forced, so it is a cut marker (PR #73 review 2).
		{cat("text -----BEGIN PRI", "VATE KEY-----\nMIIEab"), true, "text -----BEGIN" + ellipsis + "cut"},
	} {
		if got := MarkCut(c.in, c.cut); got != c.want {
			t.Errorf("MarkCut(%q, %v) = %q, want %q", c.in, c.cut, got, c.want)
		}
	}
}

// mergedSpans is an independent oracle for the spans Mark must remove: the raw boundary (p.mark),
// not Redact's printed one, which also hides once-escaped forms a raw value never needs.
func mergedSpans(s string) [][2]int {
	var all [][2]int
	for _, p := range patterns {
		all = append(all, p.spans(p.mark, s)...)
	}
	for i := 1; i < len(all); i++ { // insertion sort by start
		for j := i; j > 0 && all[j][0] < all[j-1][0]; j-- {
			all[j], all[j-1] = all[j-1], all[j]
		}
	}
	var out [][2]int
	for _, x := range all {
		if n := len(out); n > 0 && x[0] <= out[n-1][1] {
			out[n-1][1] = max(out[n-1][1], x[1])
			continue
		}
		out = append(out, x)
	}
	return out
}

func FuzzMark(f *testing.F) {
	for _, fx := range fixtures() {
		for _, s := range append(fx.pos, fx.neg...) {
			f.Add(s, false, uint16(16))
			f.Add("pre "+s+" post", true, uint16(65535))
		}
	}
	f.Add(pemBlock("MIIE "+ghpToken()), false, uint16(30))
	f.Add(cat("sk", "-ant-", rep("A", 10), "_", ghpToken(), "-", rep("B", 40)), true, uint16(40))
	f.Add("x "+cat("AK", "IA", rep("Q", 40)), false, uint16(22))
	// Escaped once (a printed location), not a raw boundary: Mark leaves it, Redact hides it.
	f.Add("x%253D"+ghpToken(), false, uint16(65535))
	f.Add("x~000"+ghpToken(), true, uint16(65535))
	f.Fuzz(func(t *testing.T, s string, cut bool, limit uint16) {
		if lim := int(limit); lim < len(s)+200 {
			lout, _, _ := MarkLimit(s, cut, lim)
			if len(lout) > lim {
				t.Fatalf("MarkLimit(%q, %d) = %d bytes", s, lim, len(lout))
			}
			if name, ok := Holds(lout); ok {
				t.Fatalf("MarkLimit(%q, %d) = %q holds %s", s, lim, lout, name)
			}
			if utf8.ValidString(s) && !utf8.ValidString(lout) {
				t.Fatalf("MarkLimit(%q, %d) = %q is not valid UTF-8", s, lim, lout)
			}
		}
		out := MarkCut(s, cut)
		if name, ok := Holds(out); ok {
			t.Fatalf("MarkCut(%q) = %q still holds %s", s, out, name)
		}
		if Mark(Mark(s)) != Mark(s) {
			t.Fatalf("Mark is not idempotent on %q", s)
		}
		if utf8.ValidString(s) && !utf8.ValidString(out) {
			t.Fatalf("MarkCut(%q) = %q is not valid UTF-8", s, out)
		}
		for _, p := range patterns { // the literal prefilter never drops a match
			for _, re := range []*regexp.Regexp{p.re, p.mark, p.redact} {
				if got, all := p.spans(re, s), p.scan(re, s); !reflect.DeepEqual(got, all) {
					t.Fatalf("%s: prefilter %v dropped spans on %q: %v vs %v", p.name, p.hints, s, got, all)
				}
			}
		}
		spans := mergedSpans(s)
		var outside strings.Builder
		last := 0
		for _, x := range spans {
			outside.WriteString(s[last:x[0]])
			outside.WriteByte(0)
			last = x[1]
		}
		outside.WriteString(s[last:])
		for _, p := range patterns {
			for _, x := range p.spans(p.mark, s) {
				tok := s[x[0]:x[1]]
				if !strings.Contains(outside.String(), tok) && strings.Contains(out, tok) {
					t.Fatalf("MarkCut(%q) = %q leaks %q", s, out, tok)
				}
			}
		}
	})
}

func TestMarkLimit(t *testing.T) {
	tok := ghpToken()
	marked := "ghp_" + ellipsis + "sha256:" + hashHex(tok)
	// The marker would cross the limit: it is dropped whole, never cut part way.
	out, tail, trunc := MarkLimit("abc "+tok, false, 10)
	if out != "abc " || tail || !trunc {
		t.Errorf("marker over limit: %q %v %v", out, tail, trunc)
	}
	// Fits exactly.
	out, _, trunc = MarkLimit("abc "+tok, false, 4+len(marked))
	if out != "abc "+marked || trunc {
		t.Errorf("exact fit: %q %v", out, trunc)
	}
	// Literal text is cut on a rune boundary.
	out, _, trunc = MarkLimit("ab"+ellipsis+"cd", false, 4)
	if out != "ab" || !trunc {
		t.Errorf("rune boundary: %q %v", out, trunc)
	}
	// The tail is reported.
	out, tail, trunc = MarkLimit(cat("text gh", "p_abc"), true, -1)
	if out != "text ghp_"+ellipsis+"cut" || !tail || trunc {
		t.Errorf("tail: %q %v %v", out, tail, trunc)
	}
	// No limit, nothing to do.
	if out, tail, trunc = MarkLimit("plain", true, -1); out != "plain" || tail || trunc {
		t.Errorf("plain: %q %v %v", out, tail, trunc)
	}
}

// A plain-text cut at the limit must not leave a new token: "AKIA"+16 upper followed by more
// upper is not a token, but cut after 20 bytes it would be (DIFF-REVIEW finding 1).
func TestMarkLimitCutMakesNoToken(t *testing.T) {
	s := "x " + cat("AK", "IA", rep("Q", 40))
	out, _, trunc := MarkLimit(s, false, 2+20)
	if !trunc || len(out) > 22 {
		t.Fatalf("out %q trunc %v", out, trunc)
	}
	if name, ok := Holds(out); ok {
		t.Fatalf("the cut made a %s token: %q", name, out)
	}
}

// Mark shares Redact's boundary, so a lockfile value holding a token after a pointer or percent
// escape is marked too (cli#72, Q2).
func TestMarkAfterPointerEscape(t *testing.T) {
	tok := ghpToken()
	for _, pre := range []string{"~1", "~0", "~01", "~00", "%25", "%3D"} {
		got := Mark("x " + pre + tok)
		want := "x " + pre + "ghp_" + ellipsis + "sha256:" + hashHex(tok)
		if got != want {
			t.Errorf("Mark(%q) = %q, want %q", pre+"…", got, want)
		}
	}
}

// A cut token right after a pointer or percent escape is still at a token boundary, as in Mark
// (cli#72 A1).
func TestMarkCutTailAfterPointerEscape(t *testing.T) {
	for _, pre := range []string{"~1", "~0", "~01", "~00", "%3D", "%2f", `\n`, `\r`, `\u200b`} {
		in := "x " + pre + cat("gh", "p_abc")
		if got, want := MarkCut(in, true), "x "+pre+"ghp_"+ellipsis+"cut"; got != want {
			t.Errorf("MarkCut(%q) = %q, want %q", in, got, want)
		}
	}
	if in := cat("x %zgh", "p_abc"); MarkCut(in, true) != in {
		t.Errorf("MarkCut(%q) marked a token that is not at a boundary", in)
	}
}

func TestHoldsPrefixAfterPointerEscape(t *testing.T) {
	for _, pre := range []string{"~1", "~0", "~01", "~00", "%3D", "%2f", `\n`, `\r`, `\u200b`} {
		if s := "x " + pre + cat("gh", "p_abc"); !HoldsPrefix(s) {
			t.Errorf("HoldsPrefix(%q) = false", s)
		}
	}
	for _, s := range []string{cat("x ~2gh", "p_abc"), cat("x %zgh", "p_abc"), cat("xyzgh", "p_abc")} {
		if HoldsPrefix(s) {
			t.Errorf("HoldsPrefix(%q) = true", s)
		}
	}
}

// The identity refusal (Holds, Find) uses the same escape boundary as Redact and Mark, so a
// key or name holding a token after ~0, ~1 or %XX is refused, not written raw (cli#72 review).
func TestHoldsAfterPointerEscape(t *testing.T) {
	tok := ghpToken()
	for _, pre := range []string{"~1", "~0", "~01", "~00", "%3D", "%2f"} {
		if _, ok := Holds("k" + pre + tok); !ok {
			t.Errorf("Holds(k%s<token>) = false", pre)
		}
		if ms := Find(map[string]any{"k" + pre + tok: "v"}); len(ms) == 0 {
			t.Errorf("Find(key k%s<token>) found nothing", pre)
		}
	}
	for _, pre := range []string{"z", "~2", "%z", "~0z"} {
		if _, ok := Holds("k" + pre + tok); ok {
			t.Errorf("Holds(k%s<token>) = true", pre)
		}
	}
}

// TestEndsInCutToken (cli#128): a pattern prefix at a token boundary (an escape included) whose
// token bytes run to the end of s is a cut token, however far back it starts; a prefix inside a
// word, or one whose run stops before the end, is not.
func TestEndsInCutToken(t *testing.T) {
	sk := cat("sk", "-")
	for _, c := range []struct {
		s    string
		want bool
	}{
		{"x " + sk + strings.Repeat("a", 150), true},
		{"x%2F" + sk + strings.Repeat("a", 150), true},
		{sk + "ab", true},
		{"task" + sk + strings.Repeat("a", 150), false},
		{"x " + sk + "learn " + strings.Repeat("a", 150), false},
		{"x " + sk + "learn!", false},
	} {
		if got := EndsInCutToken(c.s); got != c.want {
			t.Errorf("EndsInCutToken(%.30q…) = %v, want %v", c.s, got, c.want)
		}
	}
}

// TestRedactCutEvidenceKey (cli#128): a mapped evidence key, <kept>…<64 hex>, whose kept part
// ends in a cut token prints with that token replaced; the hex and the text before stay.
func TestRedactCutEvidenceKey(t *testing.T) {
	hex := strings.Repeat("a1", 32)
	tok := cat("sk", "-") + "svcacct-" + strings.Repeat("Ab3", 20)
	for _, c := range []struct{ in, want string }{
		{`tools "kk ` + tok + "…" + hex + `"`, `tools "kk <redacted:cut>…` + hex + `"`},
		{"kk%2F" + tok + "…" + hex, "kk%2F<redacted:cut>…" + hex},
		// Escaped once more by a location escaper (raw %3D, ~00, ~01), as printLead takes them.
		{"kk%253D" + tok + "…" + hex, "kk%253D<redacted:cut>…" + hex},
		{"kk~001" + tok + "…" + hex, "kk~001<redacted:cut>…" + hex},
		{"kk~000" + tok + "…" + hex, "kk~000<redacted:cut>…" + hex},
		// The ellipsis escaped as text output writes it.
		{"kk " + tok + `\u2026` + hex, "kk <redacted:cut>" + `\u2026` + hex},
		{"task" + tok + "…" + hex, "task" + tok + "…" + hex},
		{"kk " + tok + "!…" + hex, "kk " + tok + "!…" + hex},
		{"kk " + tok + "…" + hex[:60], "kk " + tok + "…" + hex[:60]},
	} {
		if got := Redact(c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestRedactCutKeysIsLinear (cli#128): many mapped keys, and one long token run before a hash,
// are redacted in linear time (about 0.1 s without -race; quadratic would take hours).
func TestRedactCutKeysIsLinear(t *testing.T) {
	hex := strings.Repeat("a1", 32)
	for _, s := range []string{
		strings.Repeat("x "+cat("sk", "-")+"abc…"+hex, 1<<20/80),
		"x " + cat("sk", "-") + strings.Repeat("a", 1<<20) + "…" + hex,
		strings.Repeat("…"+hex, 1<<20/70),
	} {
		t0 := time.Now()
		Redact(s)
		if el := time.Since(t0); el > 10*time.Second {
			t.Errorf("Redact on %d bytes took %v", len(s), el)
		}
	}
}

// TestAtPrintBoundaryMatchesPattern (cli#128): atPrintBoundary agrees with printBoundaryEnd (the
// regexp printLead is built from) after every short lead, escaped escapes included.
func TestAtPrintBoundaryMatchesPattern(t *testing.T) {
	for _, lead := range []string{"", "x", "x ", "x%3D", "x%253D", "x%25", "x~0", "x~00", "x~000", "x~001", "x~01", `x\n`, `x\u0041`, "x%2520", "aa~0001", "x\x1b[32m", `x\x1b[32m`, "x[32m"} {
		s := lead + "k"
		i := len(lead)
		want := i == 0 || printBoundaryEnd.MatchString(s[max(0, i-maxBoundary):i])
		if got := atPrintBoundary(s, i); got != want {
			t.Errorf("atPrintBoundary(%q, %d) = %v, want %v", s, i, got, want)
		}
	}
}

// A token hides its dotted tail too, and the hash covers all of it.
func TestMarkDottedGitLabToken(t *testing.T) {
	for _, tail := range []string{"", ".01.0z1234567", ".0z1234567"} {
		tok := cat("gl", "pat-", rep("aB3_", 7), tail)
		if got, want := Mark("x "+tok+" y"), "x glpat-"+ellipsis+"sha256:"+hashHex(tok)+" y"; got != want {
			t.Errorf("Mark(%q) = %q, want %q", tok, got, want)
		}
	}
}

// TestCutDottedToken: a dot is no token byte, yet SendGrid and GitLab tokens hold dots, so a cut
// anywhere in one must still hide it: in a cut value (MarkCut), in an evidence key that is refused
// (EndsInCutToken) and in one that is printed (Redact).
func TestCutDottedToken(t *testing.T) {
	sg := cat("S", "G.", rep("aB", 11), ".", rep("c3", 21), "_")
	gl := cat("gl", "pat-", rep("aB3_", 7), ".01.", "0z1234567")
	for _, c := range []struct{ tok, prefix string }{{sg, "SG."}, {gl, "glpat-"}, {ghAppToken(), "ghs_"}} {
		for n := len(c.prefix); n < len(c.tok); n++ {
			s := "see " + c.tok[:n]
			if got, want := MarkCut(s, true), "see "+c.prefix+ellipsis+"cut"; got != want {
				t.Errorf("MarkCut(%q) = %q, want %q", s, got, want)
			}
			if !EndsInCutToken(s) {
				t.Errorf("EndsInCutToken(%q) = false", s)
			}
			key := s + ellipsis + hashHex("k")
			if got := Redact(key); got != "see <redacted:cut>"+ellipsis+hashHex("k") {
				t.Errorf("Redact(%q) = %q", key, got)
			}
		}
	}
	for _, s := range []string{"see foo.bar.baz", cat("MS", "G.ab"), cat("x agl", "pat-ab.01."), cat("S", "G.a.b.c.d"), cat("S", "G. ab")} {
		if EndsInCutToken(s) {
			t.Errorf("EndsInCutToken(%q) = true", s)
		}
	}
}

// DropCutToken is for printed text a limit has cut: what may be the start of a token goes, the
// rest stays as it was (so a forwarded value cut with it is still recognised), and nothing is
// added.
func TestDropCutToken(t *testing.T) {
	for in, want := range map[string]string{
		cat("text gh", "p_abc"):                 "text ",
		cat("dsn://u:gh", "p_abc"):              "dsn://u:",
		cat("text S", "G.", rep("aB", 11), "."): "text ",
		"text " + ghAppToken()[:250]:            "text ",
		"text \x1b[31m" + cat("gh", "p_abc"):    "text \x1b[31m",
		"plain text":                            "plain text",
		cat("xyzgh", "p_abc"):                   cat("xyzgh", "p_abc"),
		"":                                      "",
	} {
		if got := DropCutToken(in); got != want {
			t.Errorf("DropCutToken(%q) = %q, want %q", in, got, want)
		}
	}
}

// HoldsMarker recognises what Mark leaves for every pattern, and nothing that merely looks close.
func TestHoldsMarker(t *testing.T) {
	for _, p := range prefixes {
		if m := "x " + p + ellipsis + "sha256:" + rep("0f", 32) + " y"; !HoldsMarker(m) {
			t.Errorf("HoldsMarker(%q) = false", m)
		}
	}
	for _, tok := range []string{cat("gh", "p_", rep("a1B2", 9)), cat("SG", ".", rep("aB", 11), ".", rep("c", 43)), cat("AK", "IA", rep("Z7", 8))} {
		if HoldsMarker(tok) || !HoldsMarker(Mark("key="+tok+",")) {
			t.Errorf("a %s token: want its marker recognised, and only that", tok[:4])
		}
	}
	for _, s := range []string{"", "sha256:" + rep("0f", 32), ellipsis + "sha256:" + rep("0f", 32), "ghp_" + ellipsis + "cut",
		"ghp_" + ellipsis + "sha256:" + rep("0f", 31), "ghp_" + ellipsis + "sha256:" + rep("0F", 32), "ghp_...sha256:" + rep("0f", 32)} {
		if HoldsMarker(s) {
			t.Errorf("HoldsMarker(%q) = true", s)
		}
	}
}
