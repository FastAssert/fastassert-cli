package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// jsonString is s as canon writes it inside a JSON string: control characters escaped, other
// runes raw.
func jsonString(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '"' || r == '\\':
			b.WriteString(`\` + string(r))
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// withToolName writes a valid run for role viewer, then rewrites its one tool's name to name,
// so that ReadDir's Decode refuses it and echoes the name in its error.
func withToolName(t *testing.T, dir, name string) {
	t.Helper()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("zz", "")}})
	writeMarker(t, dir, "r1")
	p := filepath.Join(dir, ".fastassert", "surface", "viewer.json")
	b := strings.Replace(readFile(t, p), `"name": "zz"`, `"name": "`+jsonString(name)+`"`, 1)
	if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

var leadRunes = []string{"\n", "\t", "\x00", "\u200b", "\u202e", " "}

// A token after a control or format rune in an echoed tool name never reaches the output:
// under %q the rune prints as an escape whose last character is a letter or digit.
func TestLockRedactsEscapedToolName(t *testing.T) {
	for _, pre := range leadRunes {
		t.Run(fmt.Sprintf("%U", []rune(pre)[0]), func(t *testing.T) {
			dir := t.TempDir()
			withToolName(t, dir, "zz"+pre+ghToken)
			code, _, stderr := lockIn(t, dir, noEnv, "--update")
			if code != 2 || !strings.Contains(stderr, "<redacted:github-token>") {
				t.Fatalf("exit %d stderr %q", code, stderr)
			}
		})
	}
}

// The same for a server name in Merge's different-servers error. Server names refuse control
// characters, so only the format runes and a space apply.
func TestLockRedactsServerName(t *testing.T) {
	for _, pre := range []string{"\u200b", "\u202e", " ", "\ufeff"} {
		t.Run(fmt.Sprintf("%U", []rune(pre)[0]), func(t *testing.T) {
			dir := t.TempDir()
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")},
				server: &surface.Server{Name: "srv" + pre + ghToken, Version: "1", ProtocolVersion: "1"}})
			writeRun(t, dir, "r1", sf{role: "admin", tools: []any{tool("a", "")},
				server: &surface.Server{Name: "other", Version: "1", ProtocolVersion: "1"}})
			writeMarker(t, dir, "r1")
			code, _, stderr := lockIn(t, dir, noEnv, "--update")
			if code != 2 || !strings.Contains(stderr, "<redacted:github-token>") {
				t.Fatalf("exit %d stderr %q", code, stderr)
			}
		})
	}
}

// A whole PEM private key in an echoed name: no header, body or END line is printed.
func TestLockRedactsPEM(t *testing.T) {
	begin, end := "-----BEGIN "+"RSA PRIVATE KEY-----", "-----END "+"RSA PRIVATE KEY-----"
	body := "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
	dir := t.TempDir()
	withToolName(t, dir, "zz"+begin+"\n"+body+"\n"+body+"\n"+end+"\n")
	code, stdout, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 2 || !strings.Contains(stderr, "<redacted:private-key>") {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	for _, part := range []string{"-----BEGIN", body, "-----END", "PRIVATE KEY"} {
		if strings.Contains(stdout+stderr, part) {
			t.Errorf("output carries %q: %q", part, stderr)
		}
	}
}

// surface --stdin refuses a token in an evidence key (an invalid tool name) without printing it:
// the key is the only copy of the name, so it cannot be redacted (cli#19).
func TestSurfaceRedactsEvidenceKey(t *testing.T) {
	for _, pre := range leadRunes {
		t.Run(fmt.Sprintf("%U", []rune(pre)[0]), func(t *testing.T) {
			name := jsonString("bad" + pre + ghToken)
			pages := `{"tools":[{"tools":[{"name":"` + name + `"}]}]}`
			code, stdout, stderr := runIn(t, t.TempDir(), env("r1", pages), "--stdin", "--print")
			if code != 4 || stdout != "" || !strings.Contains(stderr, "MCP03.poison.tool-name-invalid") {
				t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
			}
			if strings.Contains(stderr, ghToken) || !strings.Contains(stderr, "(github-token)") {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

// surface --stdin: a token as the marker's run ID in the mismatch line is redacted.
func TestSurfaceRedactsMarker(t *testing.T) {
	dir := t.TempDir()
	writeMarker(t, dir, ghToken)
	code, _, stderr := runIn(t, dir, env("r1", onePage), "--stdin", "--write")
	if code != 2 || strings.Contains(stderr, ghToken) || !strings.Contains(stderr, "<redacted:github-token>") {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
}
