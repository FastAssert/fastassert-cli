package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// promptsEnv is a stdin envelope of one prompts page.
func promptsEnv(t *testing.T, run string, ps ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"prompts": []any{map[string]any{"prompts": ps}}})
	if err != nil {
		t.Fatal(err)
	}
	return env(run, string(b))
}

// surfaceRun writes one run through surface --stdin (so Build makes the evidence keys) and its
// marker.
func surfaceRun(t *testing.T, dir, run, stdin string) {
	t.Helper()
	clearRun(t, dir)
	if code, _, stderr := runIn(t, dir, stdin, "--stdin", "--write"); code != 0 {
		t.Fatalf("surface --stdin: exit %d stderr %q", code, stderr)
	}
	writeMarker(t, dir, run)
}

// TestEvidenceKeyCollision (cli#128): prompt A carries a cut description R; prompt B, whose key
// shares A's first 256 bytes, is locked with R's visible part, then given R itself. B's
// visible text is unchanged, so only its evidence shows the new hidden tail; before cli#128 that
// record merged with A's and audit said match.
func TestEvidenceKeyCollision(t *testing.T) {
	dir := t.TempDir()
	a, b := strings.Repeat("k", 256)+"_a", strings.Repeat("k", 256)+"_b"
	r := strings.Repeat("x", surface.MaxDescription) + " hidden tail"
	surfaceRun(t, dir, "r1", promptsEnv(t, "r1",
		map[string]any{"name": a, "description": r}, map[string]any{"name": b, "description": r[:surface.MaxDescription]}))
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("lock --update: exit %d stderr %q", code, stderr)
	}
	surfaceRun(t, dir, "r2", promptsEnv(t, "r2",
		map[string]any{"name": a, "description": r}, map[string]any{"name": b, "description": r}))
	code, stdout, stderr := auditIn(t, dir, noEnv)
	all := stdout + stderr
	if code != 1 || !strings.Contains(all, "fastassert.lock: changed") || strings.Contains(all, "fastassert.lock: match") {
		t.Fatalf("exit %d, want 1 with fastassert.lock changed:\n%s", code, all)
	}
	if !strings.Contains(all, "evidence") || !strings.Contains(all, "findings: 2 ") {
		t.Fatalf("want an evidence change and a finding for each prompt:\n%s", all)
	}
}

// openaiName is a 244-byte name holding a variable-length OpenAI key from byte 77 to past the
// 189-byte cut: its prefix lies more than 100 bytes before the cut, and the second random run is
// cut below its 20-character minimum, so no whole token is left in the kept part.
func openaiName(lead string) (name, body string) {
	run := strings.Repeat("aB3x", 19)[:74]
	body = "sk-" + "svcacct-" + run + "T3Blbk" + "FJ" + run
	return lead + body, body
}

// TestLockMappedEvidenceKeyCutInToken (cli#128): an invalid tool name's evidence key is the only
// copy of the name in the lockfile, so one whose kept part ends in a cut token (a pattern prefix
// at a token boundary, then token bytes to the cut: secrets.EndsInCutToken) is refused (exit 4).
// A prefix the token bytes do not carry to the cut is written: it holds no part of a token. A
// prompt or resource name is stored whole in its entry, where Holds sees a whole token, so its
// evidence key is never refused for a prefix (cli#128 review).
func TestLockMappedEvidenceKeyCutInToken(t *testing.T) {
	cut, _ := openaiName(strings.Repeat("k", 76) + " ")
	pat := strings.Repeat("k", 149) + " " + "github" + "_pat_" + strings.Repeat("A1", 50)
	tool := func(name string) string { return env("r1", `{"tools":[{"tools":[{"name":"`+name+`"}]}]}`) }
	long := strings.Repeat("x", surface.MaxDescription) + " tail"
	for _, c := range []struct {
		what, stdin string
		want        int
	}{
		{"tool, OpenAI key cut", tool(cut), 4},
		{"tool, fine-grained GitHub token cut", tool(pat), 4},
		{"tool, prefix then filler", tool(strings.Repeat("k", 119) + ":" + "gh" + "p_" + strings.Repeat("!", 177)), 0},
		{"tool, a word starting with the prefix", tool(strings.Repeat("k", 50) + " " + "sk-" + "learn " + strings.Repeat("!", 150)), 0},
		{"prompt, prefix in the last kept bytes", promptsEnv(t, "r1", map[string]any{"name": strings.Repeat("k", 169) + " " + "sk-" + "learn" + strings.Repeat("!", 60), "description": long}), 0},
		{"prompt, a long sk- word to the cut", promptsEnv(t, "r1", map[string]any{"name": strings.Repeat("k", 150) + " " + "sk-" + strings.Repeat("learn-more-", 10), "description": long}), 0},
		{"resource, a long sk- word to the cut", env("r1", `{"resources":[{"resources":[{"uri":"https://docs.example.com/`+strings.Repeat("a/", 70)+"sk-"+strings.Repeat("learn-more-", 10)+`","name":"r","description":"`+long+`"}]}]}`), 0},
		{"resource, prefix in the last kept bytes", env("r1", `{"resources":[{"resources":[{"uri":"https://docs.example.com/`+strings.Repeat("a/", 70)+"sk-"+`learn/x","name":"r","description":"`+long+`"}]}]}`), 0},
		{"prompt, whole OpenAI key in its name", promptsEnv(t, "r1", map[string]any{"name": cut, "description": long}), 4},
	} {
		dir := t.TempDir()
		if code, _, stderr := runIn(t, dir, c.stdin, "--stdin", "--write"); code != c.want { // cli#19: refused before it is written
			t.Errorf("%s: surface exit %d stderr %q, want %d", c.what, code, stderr, c.want)
		}
		oldSurfaceRun(t, dir, "r1", c.stdin)
		code, _, stderr := lockIn(t, dir, noEnv, "--update")
		if code != c.want {
			t.Errorf("%s: exit %d stderr %q, want %d", c.what, code, stderr, c.want)
		}
		if _, err := os.Lstat(lockPath(dir)); (err == nil) != (c.want == 0) {
			t.Errorf("%s: lockfile written %v, want %v", c.what, err == nil, c.want == 0)
		}
	}
}

// TestCutTokenNotPrinted (cli#128 review): an evidence key cut inside a token is printed
// with the cut token redacted in audit's text, JSON and SARIF, for a tool,
// a prompt and a resource. Before the 189-byte cut such a key of 244 bytes was printed whole,
// where Redact saw the whole token.
func TestCutTokenNotPrinted(t *testing.T) {
	long := strings.Repeat("x", surface.MaxDescription) + " tail"
	tool, body := openaiName(strings.Repeat("k", 76) + " ")
	uri, _ := openaiName("file:///" + strings.Repeat("k", 68) + "/")
	esc, _ := openaiName(strings.Repeat("k", 74) + "%3D") // printed as %253D in a location
	for _, c := range []struct{ what, pages string }{
		{"tool", `{"tools":[{"tools":[{"name":"a"},{"name":"` + tool + `"}]}]}`},
		{"tool after an escape", `{"tools":[{"tools":[{"name":"a"},{"name":"` + esc + `"}]}]}`},
		{"prompt", `{"tools":[{"tools":[{"name":"a"}]}],"prompts":[{"prompts":[{"name":"` + tool + `","description":"` + long + `"}]}]}`},
		{"resource", `{"tools":[{"tools":[{"name":"a"}]}],"resources":[{"resources":[{"uri":"` + uri + `","name":"r","description":"` + long + `"}]}]}`},
	} {
		dir := t.TempDir()
		surfaceRun(t, dir, "r1", env("r1", `{"tools":[{"tools":[{"name":"a"}]}]}`))
		if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
			t.Fatalf("%s: lock --update: exit %d stderr %q", c.what, code, stderr)
		}
		clearRun(t, dir)
		code, _, refusal := runIn(t, dir, env("r2", c.pages), "--stdin", "--write") // cli#19: refused before it is written
		if code != 4 {
			t.Errorf("%s: surface exit %d stderr %q, want 4", c.what, code, refusal)
		}
		oldSurfaceRun(t, dir, "r2", env("r2", c.pages))
		out := map[string]string{"surface refusal": refusal}
		for _, f := range []string{"text", "json", "sarif"} {
			_, stdout, stderr := auditIn(t, dir, noEnv, "-f", f)
			out["audit "+f] = stdout + stderr
			if !strings.Contains(stdout, "redacted:cut") {
				t.Errorf("%s: audit -f %s stdout has no redacted cut key:\n%s", c.what, f, stdout)
			}
		}
		_, stdout, stderr := auditIn(t, dir, noEnv, "--all") // each finding's pointer too
		out["audit --all"] = stdout + stderr
		for where, text := range out {
			if strings.Contains(text, body[:20]) || strings.Contains(text, body[30:50]) {
				t.Errorf("%s: %s prints the cut token:\n%s", c.what, where, text)
			}
		}
	}
}

// TestLockInvalidToolTokenPastKeep (cli#128, stated behaviour change): an invalid tool name
// whose token lies wholly past byte 189 is written, as one past byte 256 always was: only the
// kept 189 bytes and hashes reach the lockfile, never a token character.
func TestLockInvalidToolTokenPastKeep(t *testing.T) {
	name := strings.Repeat("k", 200) + ":" + ghToken
	dir := t.TempDir()
	surfaceRun(t, dir, "r1", env("r1", `{"tools":[{"tools":[{"name":"`+name+`"}]}]}`))
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	b, err := os.ReadFile(lockPath(dir)) //nolint:gosec // G304: the test's own temp dir
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), ghToken[:6]) {
		t.Fatal("the lockfile holds token characters")
	}
}
