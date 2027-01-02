package secrets

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Fixtures are assembled at run time so the repository never holds a string that a secret
// scanner (or GitHub push protection) would take for a live key.
func rep(s string, n int) string { return strings.Repeat(s, n) }

func cat(parts ...string) string { return strings.Join(parts, "") }

type fixture struct {
	pattern string
	pos     []string
	neg     []string
}

// ghAppToken is a dummy GitHub App installation token in the format of 2026: ghs_<app id>_<JWT>.
func ghAppToken() string {
	return cat("gh", "s_", "123456", "_", "ey", "J", rep("aB3-", 9), ".", "ey", "J", rep("xY_9", 75), ".", rep("Qz7k", 40), "_w")
}

func fixtures() []fixture {
	alnum36 := rep("a1B2", 9)
	return []fixture{
		{"github-token", []string{
			cat("gh", "p_", alnum36),
			cat("token gh", "o_", alnum36, " here"),
			cat("gh", "u_", alnum36), cat("gh", "s_", alnum36), cat("gh", "r_", alnum36),
			cat("x_gh", "p_", alnum36),
			cat("github", "_pat_", rep("A1", 11), "_", rep("b2", 29), "c"),
			ghAppToken(), cat("x=", ghAppToken(), "."),
			cat("gh", "s_123456_", "ey", "J", rep("aB3-", 9), ".", rep("xY_9", 20), ".", rep("Qz7k", 10)), // GitHub calls the token opaque: only the header is checked
		}, []string{
			cat("gh", "s_v1_production_us.controller_service.request_count"), // a dotted name, no JWT
			cat("gh", "s_123456_", "ey", "J", rep("aB3-", 9)),                // no payload or signature
			cat("gh", "p_", rep("a1", 10)),                                   // too short
			cat("gh", "x_", alnum36),                                         // unknown prefix
			cat("agh", "p_", alnum36),                                        // inside a word
			cat("github", "_pat_", rep("A", 20)),                             // too short
		}},
		{"aws-access-key-id", []string{
			cat("AK", "IA", rep("Z7", 8)),
			cat("key=AS", "IA", rep("Q3", 8), ";"),
		}, []string{
			cat("AK", "IA", rep("Z7", 7)),       // 14, too short
			cat("AK", "IA", rep("Z7", 9)),       // 18, too long
			cat("AK", "IA", rep("z7", 8)),       // lower case
			cat("XAK", "IA", rep("Z7", 8)),      // inside a word
			cat("AK", "IA", "IOSFODNN7EXAMPLE"), // AWS docs example
			cat("AK", "IA", "I44QH8DHBEXAMPLE"), // AWS docs example
		}},
		{"slack-token", []string{
			cat("xo", "xb-", "1234567890-abcdefghij"),
			cat("xo", "xp-", rep("9", 12)),
		}, []string{
			cat("xo", "xz-", "1234567890-abcdefghij"),
			cat("xo", "xb-", "short"),
		}},
		{"anthropic-key", []string{
			cat("sk", "-ant-", "api03-", rep("Ab3_", 20)),
		}, []string{
			cat("sk", "-ant-", "short"),
		}},
		{"openai-key", []string{
			cat("sk", "-", rep("aB3", 7), "T3Blbk", "FJ", rep("cD4", 7)),
			cat("sk", "-proj-", rep("aB3-_", 10)),
		}, []string{
			cat("sk", "-", rep("aB3", 5)),
			cat("sk", "-learn-compatible-estimators-and-pipelines"),
			cat("sk", "-proj-", "short"),
		}},
		{"google-api-key", []string{
			cat("AI", "za", rep("Sy", 17), "Q"),
		}, []string{
			cat("AI", "za", rep("Sy", 10)),
			cat("xAI", "za", rep("Sy", 17), "Q"),
		}},
		{"stripe-live-key", []string{
			cat("sk", "_live_", rep("4eC39H", 4)),
			cat("rk", "_live_", rep("4eC39H", 5)),
		}, []string{
			cat("sk", "_test_", rep("4eC39H", 4)),
			cat("sk", "_live_", "short"),
		}},
		{"private-key", []string{
			cat("-----BEGIN ", "PRIVATE KEY-----"),
			cat("x\n-----BEGIN ", "RSA PRIVATE KEY-----\nMII"),
			cat("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
			cat("-----BEGIN ", "ENCRYPTED PRIVATE KEY-----"),
		}, []string{
			cat("-----BEGIN ", "PUBLIC KEY-----"),
			cat("-----BEGIN ", "CERTIFICATE-----"),
		}},
		{"npm-token", []string{
			cat("np", "m_", alnum36),
			cat("//registry/:_authToken=np", "m_", alnum36, "\n"),
		}, []string{
			cat("np", "m_", alnum36, "a"), // 37, too long
			cat("np", "m_", rep("a1", 17)),
			"npm_config_registry",
		}},
		// Newer GitLab tokens end in .<2 base36>.<9 base36>, an earlier form in .<9 base36>:
		// handbook.gitlab.com, design documents, cells/routable_tokens.
		{"gitlab-token", []string{
			cat("gl", "pat-", rep("aB3_-", 4)),
			cat("gl", "pat-", rep("aB3_", 7), ".01.", "0z1234567"),
			cat("gl", "pat-", rep("aB3_", 7), ".", "0z1234567"),
		}, []string{
			cat("gl", "pat-", rep("aB3", 6)),            // 18, too short
			cat("docs/gl", "pat-migration-guide-2026"),  // a slug: no upper-case letter
			cat("gl", "pat-rotation-and-expiry-checks"), // the same, no digit either
			cat("agl", "pat-", rep("aB3_-", 4)),         // inside a word
		}},
		{"huggingface-token", []string{
			cat("h", "f_", rep("aBcDe", 6), "aBcD"),
		}, []string{
			cat("h", "f_", rep("aBcDe", 7)), // 35, too long
			"hf_hub_download",
		}},
		{"sendgrid-key", []string{
			cat("S", "G.", rep("aB", 11), ".", rep("c3", 21), "_"),
		}, []string{
			cat("S", "G.", rep("aB", 11), ".", rep("c3", 21)), // 42, too short
			cat("S", "G.", rep("aB", 10), ".", rep("c3", 21), "_"),
			cat("MS", "G.", rep("aB", 11), ".", rep("c3", 21), "_"), // inside a word
		}},
	}
}

func TestSecretsPatterns(t *testing.T) {
	seen := map[string]bool{}
	for _, fx := range fixtures() {
		seen[fx.pattern] = true
		for i, s := range fx.pos {
			got := Find(s)
			if len(got) != 1 || got[0].Pattern != fx.pattern || got[0].Pointer != "" {
				t.Errorf("%s positive %d: got %+v", fx.pattern, i, got)
			}
			assertNoValue(t, got, s)
		}
		for i, s := range fx.neg {
			if got := Find(s); len(got) != 0 {
				t.Errorf("%s negative %d: got %+v", fx.pattern, i, got)
			}
		}
	}
	for _, p := range patterns {
		if !seen[p.name] {
			t.Errorf("pattern %s has no fixture", p.name)
		}
	}
}

func assertNoValue(t *testing.T, ms []Match, secret string) {
	t.Helper()
	if strings.Contains(fmt.Sprintf("%+v %#v", ms, ms), secret) {
		t.Errorf("a Match carries the secret value: %+v", ms)
	}
}

func TestFindWalk(t *testing.T) {
	gh := cat("gh", "p_", rep("a1B2", 9))
	aws := cat("AK", "IA", rep("Z7", 8))
	v := map[string]any{
		"name":        "search",
		"description": "uses " + gh,
		"inputSchema": map[string]any{
			"properties": map[string]any{
				"a/b": map[string]any{"default": aws},
				"t~":  map[string]any{"enum": []any{"x", aws, 1.0, true, nil}},
			},
		},
		aws: "key in a key",
	}
	got := Find(v)
	want := []Match{
		{Pointer: "", Pattern: "aws-access-key-id", InKey: true},
		{Pointer: "/description", Pattern: "github-token"},
		{Pointer: "/inputSchema/properties/a~1b/default", Pattern: "aws-access-key-id"},
		{Pointer: "/inputSchema/properties/t~0/enum/1", Pattern: "aws-access-key-id"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	assertNoValue(t, got, gh)
	assertNoValue(t, got, aws)
}

// A secret in a key is reported once, at the object that holds it; nothing below it is walked,
// so no pointer ever spells the key.
func TestFindKeyNotInPointer(t *testing.T) {
	aws := cat("AK", "IA", rep("Z7", 8))
	v := map[string]any{"p": map[string]any{aws: map[string]any{"d": aws}}}
	got := Find(v)
	want := []Match{{Pointer: "/p", Pattern: "aws-access-key-id", InKey: true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	assertNoValue(t, got, aws)
}

func TestFindAllowListWithRealKey(t *testing.T) {
	ex := cat("AK", "IA", "IOSFODNN7EXAMPLE")
	real := cat("AK", "IA", rep("Z7", 8))
	if got := Find(ex + " and " + ex); len(got) != 0 {
		t.Errorf("examples only: %+v", got)
	}
	if got := Find(ex + " and " + real); len(got) != 1 {
		t.Errorf("example plus a real key: %+v", got)
	}
}

func TestFindNone(t *testing.T) {
	for _, v := range []any{nil, 1.0, true, "plain", []any{}, map[string]any{}, []string{"x"}} {
		if got := Find(v); len(got) != 0 {
			t.Errorf("%#v: %+v", v, got)
		}
	}
}

func TestFindOnePerString(t *testing.T) {
	s := cat("gh", "p_", rep("a1B2", 9), " ", "AK", "IA", rep("Z7", 8))
	if got := Find(s); len(got) != 1 || got[0].Pattern != "github-token" {
		t.Errorf("got %+v", got)
	}
}

// A real key right after an allow-listed example is found whatever separates them: the
// example's trailing boundary is checked, never consumed.
func TestFindAfterExample(t *testing.T) {
	ex := cat("AK", "IA", "IOSFODNN7EXAMPLE")
	real := cat("AK", "IA", rep("Z7", 8))
	other := cat("AS", "IA", rep("Q3", 8))
	for _, s := range []string{
		ex + " " + real, ex + "," + real, ex + "\n" + real, ex + ",," + real, ex + "\"" + real,
		"[" + ex + "][" + real + "]", real + "," + other, real + " " + other,
		ex + "," + ex + "," + real,
	} {
		got := Find(s)
		if len(got) != 1 || got[0].Pattern != "aws-access-key-id" {
			t.Errorf("%q: got %+v", s, got)
		}
		r := Redact(s)
		if strings.Contains(r, real) || strings.Contains(r, other) {
			t.Errorf("Redact(%q) = %q keeps a real key", s, r)
		}
	}
	// No separator: neither is a token.
	if got := Find(ex + real); len(got) != 0 {
		t.Errorf("adjacent without a separator: %+v", got)
	}
	if got := Find(real + "x"); len(got) != 0 {
		t.Errorf("followed by a letter: %+v", got)
	}
}

func TestRedact(t *testing.T) {
	gh := cat("gh", "p_", rep("a1B2", 9))
	aws := cat("AK", "IA", rep("Z7", 8))
	ex := cat("AK", "IA", "IOSFODNN7EXAMPLE")
	in := fmt.Sprintf("servers %q and %q; %s, %s and %s", "srv "+gh, aws, ex, gh, cat("-----BEGIN ", "PRIVATE KEY-----"))
	want := fmt.Sprintf("servers %q and %q; %s, %s and %s", "srv <redacted:github-token>", "<redacted:aws-access-key-id>", ex,
		"<redacted:github-token>", "<redacted:private-key>")
	if got := Redact(in); got != want {
		t.Errorf("Redact:\n got %q\nwant %q", got, want)
	}
	if got := Redact("plain"); got != "plain" {
		t.Errorf("plain: %q", got)
	}
	for _, fx := range fixtures() {
		for _, s := range fx.pos {
			if r := Redact(s); !strings.Contains(r, "<redacted:"+fx.pattern+">") {
				t.Errorf("Redact(%s positive) = %q", fx.pattern, r)
			}
		}
		for _, s := range fx.neg {
			if r := Redact(s); r != s {
				t.Errorf("Redact(%s negative) changed it: %q", fx.pattern, r)
			}
		}
	}
	if p, ok := Holds("x " + gh); !ok || p != "github-token" {
		t.Errorf("Holds = %q, %v", p, ok)
	}
}

// TestHoldsPrefix (security N1): a pattern prefix at a token boundary in the last 100 bytes is
// what is left of a token cut at a length limit.
func TestHoldsPrefix(t *testing.T) {
	pad := func(n int) string { return rep("k", n) }
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"", false},
		{"plain text", false},
		{cat("gh", "p_"), true},
		{cat(pad(10), " gh", "p_a1"), true},
		{cat(pad(10), "gh", "p_a1"), false}, // continues a word
		{cat("x:gh", "o_"), true}, {cat("x:gh", "u_"), true}, {cat("x:gh", "s_"), true}, {cat("x:gh", "r_"), true},
		{cat("x github", "_pat_1"), true},
		{cat("x s", "k-"), true}, {cat("x s", "k-ant-"), true},
		{"task-list", false},
		{cat("x xo", "x"), true},
		{cat("x AK", "IA12"), true}, {cat("x AS", "IA"), true},
		{cat("x AI", "za"), true},
		{cat("x sk", "_live_"), true}, {cat("x rk", "_live_"), true},
		{cat("x -----", "BEGIN"), true},
		{cat("gh", "p_", pad(96)), true},  // the prefix starts exactly 100 bytes from the end
		{cat("gh", "p_", pad(97)), false}, // 101 bytes from the end
		{cat(pad(300), " gh"), false},     // only part of a prefix
	} {
		if got := HoldsPrefix(tc.s); got != tc.want {
			t.Errorf("HoldsPrefix(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}
