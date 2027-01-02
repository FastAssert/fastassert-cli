package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/redaction.lock")

// plantedTokens are one token per known pattern, assembled at run time so the repository never
// holds a string a secret scanner would take for a live key.
func plantedTokens() map[string]string {
	return map[string]string{
		"github":    ghToken,
		"aws":       "AK" + "IA" + strings.Repeat("Z7", 8),
		"slack":     "xo" + "xb-" + "1234567890-abcdefghij",
		"anthropic": "sk" + "-ant-" + "api03-" + strings.Repeat("Ab3_", 20),
		"openai":    "sk" + "-proj-" + strings.Repeat("aB3", 16),
		"google":    "AI" + "za" + strings.Repeat("Bc5", 11) + "de",
		"stripe":    "sk" + "_live_" + strings.Repeat("Xy9", 9),
		"pem": "-----BEGIN RSA PRI" + "VATE KEY-----\nMIIE " + ghToken + " body\n-----END RSA PRI" +
			"VATE KEY-----",
		"npm":         "np" + "m_" + strings.Repeat("Ab3", 12),
		"gitlab":      "gl" + "pat-" + strings.Repeat("Ab3_", 7) + ".01." + "0z1234567",
		"huggingface": "h" + "f_" + strings.Repeat("Ab", 17),
		"sendgrid":    "S" + "G." + strings.Repeat("Ab", 11) + "." + strings.Repeat("c3", 21) + "_",
	}
}

// padTo returns filler followed by end, exactly n bytes long.
func padTo(n int, end string) string {
	return strings.Repeat("x", n-len(end)) + end
}

// redactionRun is the golden fixture: every pattern in a description and in a schema value, an
// allow-listed AWS example, a description cut by Build inside a token, and one whose markers
// would push it over MaxDescription.
func redactionRun() sf {
	tok := plantedTokens()
	var tools []any
	for _, name := range []string{"anthropic", "aws", "github", "gitlab", "google", "huggingface", "npm", "openai", "pem", "sendgrid", "slack", "stripe"} {
		tools = append(tools, map[string]any{
			"name":        "t_" + name,
			"description": "uses " + tok[name] + " here",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
				"k": map[string]any{"type": "string", "default": tok[name]}}},
		})
	}
	tools = append(tools,
		map[string]any{"name": "t_example", "description": "e.g. AK" + "IA" + "IOSFODNN7EXAMPLE"},
		map[string]any{"name": "t_cut", "description": padTo(surface.MaxDescription-3, " gh"+"p_abc12")},
		map[string]any{"name": "t_over", "description": padTo(65533, " "+ghToken+" end")},
	)
	return sf{role: "viewer", tools: tools}
}

func TestLockRedactionGolden(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", redactionRun())
	writeMarker(t, dir, "r1")
	code, _, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	got, err := os.ReadFile(lockPath(dir)) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range plantedTokens() {
		if strings.Contains(string(got), tok) {
			t.Errorf("the lockfile holds the %s token", name)
		}
	}
	for _, leak := range []string{"abc12", "MIIE"} {
		if strings.Contains(string(got), leak) {
			t.Errorf("the lockfile holds %q", leak)
		}
	}
	if !strings.Contains(string(got), "AKIAIOSFODNN7EXAMPLE") {
		t.Error("the allow-listed example was redacted")
	}
	if _, err := lock.Read(got); err != nil {
		t.Fatalf("lock.Read of the written lockfile: %v", err)
	}
	golden := filepath.Join("testdata", "redaction.lock")
	if *updateGolden {
		if err := os.WriteFile(golden, got, 0o600); err != nil { //nolint:gosec // G703: fixed testdata path, -update only
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden) //nolint:gosec // fixed test path
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("lockfile differs from %s; rerun with -update and review the diff", golden)
	}
}

// ghAppToken is a dummy GitHub App installation token in the format of 2026: ghs_<app id>_<JWT>.
var ghAppToken = "gh" + "s_123456_" + "ey" + "J" + strings.Repeat("aB3-", 9) + "." + "ey" + "J" + strings.Repeat("xY_9", 75) + "." + strings.Repeat("Qz7k", 40)

// TestAuditReportsAppAndColouredToken: GitHub's longer installation token, and a token right after
// a terminal colour code, are redacted in the lockfile and reported.
func TestAuditReportsAppAndColouredToken(t *testing.T) {
	for name, desc := range map[string]string{"app token": "token: " + ghAppToken + ".", "coloured": "token: \x1b[32m" + ghToken + "\x1b[0m"} {
		dir := t.TempDir()
		writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("search", desc)}})
		writeMarker(t, dir, "r1")
		if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
			t.Fatalf("%s: lock exit %d: %s", name, code, stderr)
		}
		got, err := os.ReadFile(lockPath(dir)) //nolint:gosec // test temp dir
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got), ghToken) || strings.Contains(string(got), ghAppToken[:40]) {
			t.Errorf("%s: the lockfile holds the token", name)
		}
		if code, out, stderr := auditIn(t, dir, noEnv); code != 1 || !strings.Contains(out, "MCP01.secrets.known-token") {
			t.Errorf("%s: audit exit %d, want 1 and the finding:\n%s%s", name, code, out, stderr)
		}
	}
}

func TestLockUpdateRedactsValue(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", view: "repos", tools: []any{tool("search", "token: "+ghToken)}})
	writeMarker(t, dir, "r1")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	b := readFile(t, lockPath(dir))
	if strings.Contains(b, ghToken) || !strings.Contains(b, "token: ghp_\u2026sha256:") {
		t.Errorf("lockfile = %s", b)
	}
}

// The lockfile of a run with known tokens matches that run, and each token is a HIGH finding.
func TestAuditAfterRedactedLockIsClean(t *testing.T) {
	dir := t.TempDir()
	seedLock(t, dir, redactionRun())
	newRun(t, dir, redactionRun())
	code, stdout, stderr := auditIn(t, dir, noEnv)
	// The lockfile matches: no false change. The two cut descriptions (t_cut, t_over) are HIGH
	// MCP03.poison.description-truncated findings (cli#56, spec), and each marker is a HIGH
	// MCP01.secrets.known-token finding (cli#19), 24 strings; no other rule fires on the markers.
	if statusLine(stdout) != "fastassert.lock: match" || strings.Contains(stdout, "changed ") || strings.Contains(stdout, "evidence ") {
		t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if code != 1 || !strings.Contains(stdout, "\nHIGH: 26 failing (failOn high)\n") || strings.Count(stdout, "MCP03.poison.") != 1 || !strings.Contains(stdout, "\n  MCP03.poison.description-truncated: ") ||
		!strings.Contains(stdout, "\n  MCP01.secrets.known-token: ") || strings.Count(stdout, "\n  MCP") != 2 ||
		!locLine(stdout, "t_cut", "", "viewer/t_cut#/description", false) || !locLine(stdout, "t_over", "", "viewer/t_over#/description", false) {
		t.Errorf("exit %d stdout %q, want the two description-truncated findings and known-token only", code, stdout)
	}
}

func TestAuditSeesChangedSecret(t *testing.T) {
	dir := t.TempDir()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "key "+ghToken)}})
	changed := ghToken[:len(ghToken)-1] + "Z"
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "key "+changed)}})
	code, stdout, stderr := auditIn(t, dir, noEnv)
	if code != 1 || !strings.Contains(stdout, "\n    changed a: description\n") {
		t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

func TestAuditSeesChangedCutTail(t *testing.T) {
	payload := strings.Repeat("Qz9", 20)
	desc := func(p string) string { return padTo(65534, " sk"+"-"+p) }
	dir := t.TempDir()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", desc(payload))}})
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", desc(payload[:len(payload)-1]+"A"))}})
	code, stdout, stderr := auditIn(t, dir, noEnv)
	if code == 0 || !strings.Contains(stdout, "\n    evidence ") {
		t.Errorf("a changed hidden tail passed: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// TestLockRedactionOverCap: a marker grows a 15-byte Slack token to 77 bytes (x4.9 with its
// separator), so a run within the surface caps (14 MiB) can redact past lock.MaxLockBytes
// (64 MiB); that is a clean cap refusal and nothing is written.
func TestLockRedactionOverCap(t *testing.T) {
	if testing.Short() {
		t.Skip("14 MiB fixture")
	}
	slack := "xo" + "xb-" + "1234567890"
	chunk := strings.Repeat(slack+" ", 64) // 1 KiB
	var enum []any
	for size := 0; size < 14<<20; size += len(chunk) {
		enum = append(enum, chunk)
	}
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{map[string]any{"name": "big", "inputSchema": map[string]any{
		"type": "object", "properties": map[string]any{"k": map[string]any{"type": "string", "enum": enum}}}}}})
	writeMarker(t, dir, "r1")
	start := time.Now()
	code, _, stderr := lockIn(t, dir, noEnv, "--update")
	t.Logf("lock --update took %v", time.Since(start))
	if code != 4 || !strings.Contains(stderr, "fastassert.lock is too large") {
		t.Errorf("exit %d stderr %q, want the cap refusal", code, stderr)
	}
	noLock(t, dir)
}
