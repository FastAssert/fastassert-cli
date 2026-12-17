package main

import (
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The Python 3.12 → 3.13 docstring change (cli#126): the same text, indentation stripped.
const (
	ws312 = "Get the billing balance.\n\n    Args:\n        org: the organisation."
	ws313 = "Get the billing balance.\n\nArgs:\n    org: the organisation."
)

// wsFixture locks tools a (re-indented in the run) and b (a real change), so the gate fails on
// both and only a is labelled.
func wsFixture(t *testing.T, dir string) {
	t.Helper()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", ws312), tool("b", "Do B.")}})
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", ws313), tool("b", "Do B now.")}})
}

func TestAuditWhitespaceOnly(t *testing.T) {
	dir := t.TempDir()
	wsFixture(t, dir)
	code, out, _ := auditIn(t, dir, noEnv)
	want := "changes: 2 fail the gate (1 whitespace only)\n" +
		"  viewer: 2 changed\n" +
		"    changed b: description\n" +
		"    changed a: description (whitespace only)\n"
	if code != 1 || !strings.Contains(out, want) {
		t.Fatalf("exit %d, want 1 and %q in\n%s", code, want, out)
	}
	for _, f := range docFormats {
		d := t.TempDir()
		wsFixture(t, d)
		code, stdout, stderr := auditIn(t, d, noEnv, "-f", f)
		if code != 1 || stderr != withoutFindings(t, out) {
			t.Errorf("%s: exit %d stderr\n%s\nwant\n%s", f, code, stderr, withoutFindings(t, out))
		}
		m := oneDoc(t, f, stdout)
		if f != "json" {
			if !strings.Contains(stdout, `"surface change: tool-changed (whitespace only)"`) {
				t.Errorf("sarif has no labelled message: %s", stdout)
			}
			continue
		}
		for i, c := range at(m, "surface", "changes").([]any) {
			ch := c.(map[string]any)
			if ws, ok := ch["whitespaceOnly"]; (ch["key"] == "a") != (ok && ws == true) {
				t.Errorf("change %d %v: whitespaceOnly %v", i, ch["key"], ws)
			}
		}
	}
}

// A description cut at the size limit, or by redaction, can hide changed text past the cut; the
// visible text differing only in indentation must not earn the label.
func TestAuditWhitespaceOnlyCut(t *testing.T) {
	// Build cuts an over-long description to MaxDescription bytes and keeps the digest of the
	// whole text as evidence; a run file holds that shape. Same byte length (4 spaces vs 4 tabs),
	// so the visible text differs only in indentation; the hidden tails differ, so do the digests.
	cut := func(indent, digit string) sf {
		desc := "Head.\n" + indent + strings.Repeat("x", surface.MaxDescription-6-len(indent))
		return sf{role: "viewer", tools: []any{tool("a", desc)}, evidence: []surface.Evidence{{
			RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: "a", Digest: "sha256:" + strings.Repeat(digit, 64)}}}
	}
	t.Run("Build cut", func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, cut("    ", "0"))
		newRun(t, dir, cut("\t\t\t\t", "1"))
		code, out, _ := auditIn(t, dir, noEnv, "--all")
		if code != 1 || !strings.Contains(out, "    evidence ") || strings.Contains(out, "whitespace only") {
			t.Fatalf("exit %d, want 1, evidence changes and no label:\n%s", code, out)
		}
	})
	// The visible text after a cut can be short (D3 trims a cut that ends in whitespace), so only
	// the truncation evidence tells the hidden tail changed.
	t.Run("Build cut, short visible text", func(t *testing.T) {
		short := func(desc, digit string) sf {
			return sf{role: "viewer", tools: []any{tool("a", desc)}, evidence: []surface.Evidence{{
				RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: "a", Digest: "sha256:" + strings.Repeat(digit, 64)}}}
		}
		dir := t.TempDir()
		seedLock(t, dir, short(ws312, "0"))
		newRun(t, dir, short(ws313, "1"))
		code, out, _ := auditIn(t, dir, noEnv, "--all")
		if code != 1 || !strings.Contains(out, "    evidence ") || strings.Contains(out, "whitespace only") {
			t.Fatalf("exit %d, want 1, evidence changes and no label:\n%s", code, out)
		}
	})
	// The redaction marker pushes a 65,533-byte description past the limit, so redaction cuts it,
	// dropping the marker whole, and keeps the digest of the text before redaction as evidence;
	// text after the cut differs. Only that evidence tells.
	t.Run("redaction cut", func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "Head.\n    "+padTo(65523, " "+ghToken+" end"))}})
		newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "Head.\n\t\t\t\t"+padTo(65523, " "+ghToken+" fin"))}})
		code, out, _ := auditIn(t, dir, noEnv, "--all")
		if code != 1 || !strings.Contains(out, "changes: ") || strings.Contains(out, "whitespace only") {
			t.Fatalf("exit %d, want 1 and no label:\n%s", code, out)
		}
	})
}

// The labelled heading is painted as one lead and the stripped output is the --color never
// output (cli#109 rules).
func TestAuditWhitespaceOnlyColor(t *testing.T) {
	dir := t.TempDir()
	wsFixture(t, dir)
	_, raw, plain, _ := auditColorIn(t, dir, noEnv, "--color", "always")
	if !strings.Contains(raw, "\x1b[1mchanges\x1b[0m: 2 fail the gate (1 whitespace only)\n") {
		t.Errorf("heading not painted as one lead:\n%q", raw)
	}
	_, never, _, _ := auditColorIn(t, dir, noEnv, "--color", "never")
	if plain != never {
		t.Errorf("stripped output differs from --color never:\n%s\nwant\n%s", plain, never)
	}
	pack := corePack(t)
	for _, l := range strings.Split(plain, "\n") {
		if strings.HasPrefix(l, "changes: ") && !isLeadLine(pack, l) {
			t.Errorf("heading not a lead line: %q", l)
		}
	}
}
