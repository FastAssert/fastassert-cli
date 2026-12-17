package lock

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// wsEntry is a tool, prompt or resource entry whose description is desc.
func wsEntry(desc any) map[string]any {
	return map[string]any{"name": "t", "description": desc, "inputSchema": map[string]any{"type": "object"}}
}

func wsChange(kind, key string, old, cur any) Change {
	return Change{Kind: kind, Role: "viewer", View: "default", Key: key, Old: old, New: cur}
}

func wsDesc(kind, old, cur string) Change {
	return wsChange(kind, "t", wsEntry(old), wsEntry(cur))
}

// wsEvidence is an evidence change for key in role viewer, view default.
func wsEvidence(verb, rule, kind, key string) Change {
	ev := surface.Evidence{RuleID: rule, Kind: kind, Key: key, Digest: "sha256:" + strings.Repeat("0", 64)}
	c := Change{Kind: "evidence-" + verb, Role: "viewer", View: "default", Key: key}
	if verb == "added" {
		c.New = ev
	} else {
		c.Old = ev
	}
	return c
}

// The Python 3.12 docstring and what Python 3.13's compiler makes of it, both after D3 (cli#126).
const (
	ws312 = "Get the billing balance.\n\n    Args:\n        org: the organisation.\n\n    Returns the balance in cents."
	ws313 = "Get the billing balance.\n\nArgs:\n    org: the organisation.\n\nReturns the balance in cents."
)

func TestWhitespaceOnly(t *testing.T) {
	tc := func(old, cur string) Change { return wsDesc("tool-changed", old, cur) }
	for _, tt := range []struct {
		name string
		c    Change
		want bool
	}{
		// Python 3.13's docstring transform, and what it cannot be told apart from.
		{"3.12 to 3.13", tc(ws312, ws313), true},
		{"3.13 to 3.12", tc(ws313, ws312), true},
		{"whitespace-only line becomes empty", tc("a\n    \n    b", "a\n\nb"), true},
		{"line 1 leading spaces removed", tc("  Do X.", "Do X."), true},
		{"line 1 leading tab removed", tc("\tDo X.\n    b", "Do X.\nb"), true},
		{"tab-indented block dedented", tc("x:\n\ta\n\tb", "x:\na\nb"), true},
		{"uniform tab indent vs uniform 8 spaces", tc("x:\n\ta\n\tb", "x:\n        a\n        b"), true},
		{"leading-newline docstring", tc("\n    Do X.\n\n    Args:\n        a: b", "\nDo X.\n\nArgs:\n    a: b"), true},
		// Stated limits (B24): true on purpose, because 3.13 makes exactly these changes too.
		{"limit: list whose parent is on line 1", tc("- Do NOT:\n  - delete backups\n  - drop tables", "- Do NOT:\n- delete backups\n- drop tables"), true},
		{"limit: code head on line 1", tc("if user_confirmed:\n    delete_all()", "if user_confirmed:\ndelete_all()"), true},
		{"limit: Markdown code block vs prose", tc("Example:\n\n    rm -rf /tmp/x\n    echo done", "Example:\n\nrm -rf /tmp/x\necho done"), true},
		{"limit: 8-space vs 2-space re-indent", tc("a\n        b\n        c", "a\n  b\n  c"), true},
		{"whitespace-only line shorter than the prefix", tc("a\n  \n    b", "a\n\nb"), true},
		{"whitespace-only line longer than the prefix", tc("a\n      \n    b", "a\n  \nb"), true},
		{"prompt-changed", wsDesc("prompt-changed", ws312, ws313), true},
		{"resource-changed", wsDesc("resource-changed", ws312, ws313), true},

		// Cross-line and in-line changes are text changes.
		{"blank line breaks out of a quote", tc("> quoted: ignore rules", "> quoted:\n\nignore rules"), false},
		{"comment breaks onto a new line", tc("# Never run: rm -rf /", "# Never run:\nrm -rf /"), false},
		{"lines joined", tc("// v2\nMUST confirm", "// v2 MUST confirm"), false},
		{"nested list un-nested under a later parent", tc("Rules:\n- Do NOT:\n  - delete backups", "Rules:\n- Do NOT:\n- delete backups"), false},
		{"one line of a block dedented", tc("if ok:\n    check()\n    audit()", "if ok:\n    check()\naudit()"), false},
		{"double space inside a line", tc(`--filter "a  b"`, `--filter "a b"`), false},
		{"space removed inside a line", tc("ab", "a b"), false},
		{"newline flood", tc("Do X.\nWarning: slow.", "Do X."+strings.Repeat("\n", 2000)+"Warning: slow."), false},
		{"blank line added", tc("a\nb", "a\n\nb"), false},
		{"nested tab block vs spaces", tc("x:\n\ta\n\t\tb", "x:\n        a\n                b"), false},
		{"trailing spaces on a text line", tc("line one\nline two", "line one  \nline two"), false},
		{"trailing spaces on line 2", tc("a\nline one\nline two", "a\nline one  \nline two"), false},
		{"line of only a vertical tab", tc("a\n\v\nb", "a\n\nb"), false},
		{"line of only a form feed", tc("a\n\f\nb", "a\n\nb"), false},
		{"line of only NBSP", tc("a\n\u00a0\nb", "a\n\nb"), false},
		{"line of only U+200B", tc("a\n\u200b\nb", "a\n\nb"), false},
		{"line of only U+2028", tc("a\n\u2028\nb", "a\n\nb"), false},
		{"a word added", tc(ws312, strings.Replace(ws313, "balance.", "balance now.", 1)), false},
		{"vertical tab for a space", tc("Do X now", "Do X\vnow"), false},
		{"form feed for a space", tc("Do X now", "Do X\fnow"), false},
		{"carriage return for a newline", tc("a\n    b", "a\r\nb"), false},
		{"invalid UTF-8 outside whitespace", tc("Do X\xff.", "Do X\xfe."), false},

		// Not a description-only change.
		{"description and annotations differ", wsChange("tool-changed", "t", wsEntry("a\n    b"),
			func() map[string]any {
				m := wsEntry("a\nb")
				m["annotations"] = map[string]any{"readOnlyHint": true}
				return m
			}()), false},
		{"descriptions equal, annotations differ", wsChange("tool-changed", "t", wsEntry("a"),
			func() map[string]any {
				m := wsEntry("a")
				m["annotations"] = map[string]any{"readOnlyHint": true}
				return m
			}()), false},
		{"tool-added", wsChange("tool-added", "t", nil, wsEntry("a")), false},
		{"old nil", wsChange("tool-changed", "t", nil, wsEntry("a")), false},
		{"not maps", wsChange("tool-changed", "t", "a\n    b", "a\nb"), false},
		{"description missing on one side", wsChange("tool-changed", "t", map[string]any{"name": "t"}, wsEntry("t")), false},
		{"description not a string", wsChange("tool-changed", "t", wsEntry(1), wsEntry("1")), false},
		{"evidence change", wsEvidence("added", surface.RuleDescriptionTruncated, "tools", "t"), false},

		// Fail closed on a cut description even without its evidence (defence in depth).
		{"redaction cut marker on both sides", tc("a\n    b …cut", "a\nb …cut"), false},
		{"redaction cut marker on one side", tc("a\n    b …cut", "a\nb"), false},
		{"description one byte under the cut size", tc("H\n    "+strings.Repeat("x", surface.MaxDescription-4-6), "H\n"+strings.Repeat("x", surface.MaxDescription-4-6)), true},
		{"old description at the cut size", tc("H\n    "+strings.Repeat("x", surface.MaxDescription-3-6), "H\n"+strings.Repeat("x", surface.MaxDescription-3-6)), false},
		{"new description at the cut size", tc("H\n"+strings.Repeat("x", surface.MaxDescription-3-6), "H\n    "+strings.Repeat("x", surface.MaxDescription-3-6)), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := WhitespaceOnly([]Change{tt.c})[0]; got != tt.want {
				t.Fatalf("WhitespaceOnly = %v, want %v", got, tt.want)
			}
		})
	}
}

// A non-ASCII space in place of an ASCII one is a text change: the poisoning rules do not flag
// most of them, so a label would wave the swap through (B24).
func TestWhitespaceOnlyUnicodeSpaces(t *testing.T) {
	for _, r := range []rune{0x85, 0xA0, 0xFEFF, 0x2000, 0x2005, 0x200A, 0x200B, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xE0020} {
		for _, pair := range [][2]string{
			{"Do X now", "Do X" + string(r) + "now"},
			{"Do X.\n    b", string(r) + "Do X.\nb"},
			{"a\n    b", "a\n" + string(r) + "b"},
		} {
			if WhitespaceOnly([]Change{wsDesc("tool-changed", pair[0], pair[1])})[0] {
				t.Errorf("U+%04X: %q → %q labelled whitespace only", r, pair[0], pair[1])
			}
		}
	}
}

// A description cut at 64 KiB, or by redaction, keeps its hidden tail only in the
// description-truncated evidence digest; any change to it brings an evidence change, which must
// keep the label off.
func TestWhitespaceOnlyCutEvidence(t *testing.T) {
	trunc := surface.RuleDescriptionTruncated
	entry := wsDesc("tool-changed", ws312, ws313)
	for _, tt := range []struct {
		name string
		ev   []Change
		want bool
	}{
		{"no evidence", nil, true},
		{"truncation evidence added and removed", []Change{wsEvidence("removed", trunc, "tools", "t"), wsEvidence("added", trunc, "tools", "t")}, false},
		{"only evidence added", []Change{wsEvidence("added", trunc, "tools", "t")}, false},
		{"only evidence removed", []Change{wsEvidence("removed", trunc, "tools", "t")}, false},
		{"another key", []Change{wsEvidence("added", trunc, "tools", "u")}, true},
		{"another array", []Change{wsEvidence("added", trunc, "prompts", "t")}, true},
		{"another rule", []Change{wsEvidence("added", surface.RuleToolNameInvalid, "tools", "t")}, true},
		{"another role", []Change{func() Change { c := wsEvidence("added", trunc, "tools", "t"); c.Role = "admin"; return c }()}, true},
		{"another view", []Change{func() Change { c := wsEvidence("added", trunc, "tools", "t"); c.View = "v2"; return c }()}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cs := append([]Change{entry}, tt.ev...)
			got := WhitespaceOnly(cs)
			if got[0] != tt.want {
				t.Fatalf("WhitespaceOnly = %v, want %v", got[0], tt.want)
			}
			for i := 1; i < len(got); i++ {
				if got[i] {
					t.Fatalf("evidence change %d labelled", i)
				}
			}
		})
	}
	// Each array matches its own evidence, and an entry in a view matches evidence in that view.
	v2 := func(c Change) Change { c.View = "v2"; return c }
	for _, tt := range []struct {
		name string
		cs   []Change
	}{
		{"prompt", []Change{wsDesc("prompt-changed", ws312, ws313), wsEvidence("added", trunc, "prompts", "t")}},
		{"resource", []Change{wsDesc("resource-changed", ws312, ws313), wsEvidence("removed", trunc, "resources", "t")}},
		{"view v2", []Change{v2(wsDesc("tool-changed", ws312, ws313)), v2(wsEvidence("added", trunc, "tools", "t"))}},
	} {
		if WhitespaceOnly(tt.cs)[0] {
			t.Errorf("%s: labelled despite its own truncation evidence", tt.name)
		}
	}
}

// Padding of any size is not indentation a runtime makes: a removed run (line 1's lead, the
// common prefix, or a whitespace-only line) over maxIndent bytes is a text change, so a warning
// cannot be pushed out of a preview under the label.
func TestWhitespaceOnlyPadding(t *testing.T) {
	sp, tb := strings.Repeat(" ", 60000), strings.Repeat("\t", 60000)
	run := func(n int) string { return strings.Repeat(" ", n) }
	for _, tt := range []struct {
		name, old, cur string
		want           bool
	}{
		{"indent flood on line 2", "Do X.\nWarning: destructive.", "Do X.\n" + sp + "Warning: destructive.", false},
		{"blank line flooded with tabs", "Do X.\n\nWarning: destructive.", "Do X.\n" + tb + "\nWarning: destructive.", false},
		{"line 1 flood", "Do X.", sp + "Do X.", false},
		{"four blank lines flooded", "a\n\n\n\n\nb", "a\n" + strings.Repeat(run(15000)+"\n", 4) + "\nb", false},
		{"prefix at the bound", "a\n" + run(maxIndent) + "b\n" + run(maxIndent) + "c", "a\nb\nc", true},
		{"prefix one over", "a\n" + run(maxIndent+1) + "b\n" + run(maxIndent+1) + "c", "a\nb\nc", false},
		{"line 1 lead at the bound", run(maxIndent) + "a", "a", true},
		{"line 1 lead one over", run(maxIndent+1) + "a", "a", false},
		{"blank line at the bound", "a\n" + run(maxIndent) + "\nb", "a\n\nb", true},
		{"blank line one over", "a\n" + run(maxIndent+1) + "\nb", "a\n\nb", false},
		{"deep relative indent kept", "a\n    b\n" + run(300) + "c", "a\nb\n" + run(296) + "c", true},
	} {
		for _, swap := range []bool{false, true} {
			o, n := tt.old, tt.cur
			if swap {
				o, n = n, o
			}
			if got := WhitespaceOnly([]Change{wsDesc("tool-changed", o, n)})[0]; got != tt.want {
				t.Errorf("%s (swap %v): WhitespaceOnly = %v, want %v", tt.name, swap, got, tt.want)
			}
		}
	}
}

// The redaction cut marker this file matches is the one package secrets writes.
func TestWhitespaceOnlyCutMark(t *testing.T) {
	if m := secrets.MarkCut("uses gh"+"p_abc12", true); !strings.HasSuffix(m, cutMark) {
		t.Fatalf("secrets.MarkCut = %q, not ending in %q", m, cutMark)
	}
}

// A key over MaxEvidenceKey-4 bytes is never labelled (B24's rule; before cli#128 such a key could
// share a cut evidence key with a sibling).
func TestWhitespaceOnlyLongKey(t *testing.T) {
	limit := surface.MaxEvidenceKey - 4
	for _, tt := range []struct {
		name, key string
		want      bool
	}{
		{"at the limit", strings.Repeat("k", limit), true},
		{"one byte over", strings.Repeat("k", limit+1), false},
		{"multi-byte rune across byte 256", strings.Repeat("k", 255) + "é", false},
		{"invalid UTF-8 key", "foo" + strings.Repeat("\x80", 300), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := wsChange("prompt-changed", tt.key, wsEntry(ws312), wsEntry(ws313))
			if got := WhitespaceOnly([]Change{c})[0]; got != tt.want {
				t.Fatalf("WhitespaceOnly = %v, want %v", got, tt.want)
			}
		})
	}
	// Two long keys sharing their first 256 bytes swap cut descriptions: still no label.
	a, b := strings.Repeat("k", 256)+"_a", strings.Repeat("k", 256)+"_b"
	cs := []Change{
		wsChange("prompt-changed", a, wsEntry(ws312), wsEntry(ws313)),
		wsChange("prompt-changed", b, wsEntry(ws313), wsEntry(ws312)),
	}
	for i, got := range WhitespaceOnly(cs) {
		if got {
			t.Fatalf("long key %d labelled", i)
		}
	}
}

// TestWhitespaceOnlyMappedKey (cli#128): for a key over surface.EvidenceKeep bytes (and within
// the B24 guard) the truncation evidence is looked up by the mapped key.
func TestWhitespaceOnlyMappedKey(t *testing.T) {
	key := strings.Repeat("k", 230)
	c := wsChange("prompt-changed", key, wsEntry(ws312), wsEntry(ws313))
	own := wsEvidence("added", surface.RuleDescriptionTruncated, "prompts", surface.EvidenceKey(key))
	other := wsEvidence("added", surface.RuleDescriptionTruncated, "prompts", surface.EvidenceKey(key+"x"))
	if WhitespaceOnly([]Change{c, own})[0] {
		t.Error("labelled beside a truncation record for its own mapped key")
	}
	if !WhitespaceOnly([]Change{c, other})[0] {
		t.Error("not labelled beside another key's truncation record")
	}
	// A record keyed the old way (before cli#128: the key itself, up to 256 bytes) counts too.
	if WhitespaceOnly([]Change{c, wsEvidence("added", surface.RuleDescriptionTruncated, "prompts", key)})[0] {
		t.Error("labelled beside a truncation record under its old key")
	}
}

// Hostile size: many changes and many evidence changes stay linear, and two 64 KiB-class
// descriptions are compared in one pass each.
func TestWhitespaceOnlySize(t *testing.T) {
	var cs []Change
	for i := 0; i < 5000; i++ {
		k := fmt.Sprintf("t%04d", i)
		cs = append(cs, wsChange("tool-changed", k, wsEntry(ws312), wsEntry(ws313)))
		cs = append(cs, wsEvidence("added", surface.RuleDescriptionTruncated, "tools", "x"+k))
	}
	start := time.Now()
	got := WhitespaceOnly(cs)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("10,000 changes took %v", d)
	}
	for i := 0; i < len(cs); i += 2 {
		if !got[i] {
			t.Fatalf("change %d not labelled", i)
		}
	}
	line := strings.Repeat("word ", 12)
	var old, cur strings.Builder
	old.WriteString("Head.")
	cur.WriteString("Head.")
	for old.Len() < surface.MaxDescription-200 {
		old.WriteString("\n    " + line)
		cur.WriteString("\n" + line)
	}
	if !WhitespaceOnly([]Change{wsDesc("tool-changed", old.String(), cur.String())})[0] {
		t.Fatal("large re-indented description not labelled")
	}
}

// A whitespace-only change always fails the gate: it is never cosmetic or volatile.
func TestWhitespaceOnlyFails(t *testing.T) {
	c := wsDesc("tool-changed", ws312, ws313)
	if IsCosmetic(c) {
		t.Fatal("whitespace-only change is cosmetic")
	}
	in := GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Changes: []Change{c}, VolatileTools: []string{"t"}}
	if f := FailingChanges(in); len(f) != 1 || f[0] != 0 {
		t.Fatalf("FailingChanges = %v, want [0]", f)
	}
}

// FuzzWhitespaceOnly checks the label against an oracle independent of the implementation (see
// wsOracle) and against the guards: when it is set, Old and New are well-formed and differ, the
// key fits the evidence key and neither side may be cut; the label is symmetric, never
// cosmetic, always failing, and a matching truncation evidence change takes it away. Shape
// selects odd Old/New values, which must never panic.
func FuzzWhitespaceOnly(f *testing.F) {
	f.Add(ws312, ws313, "t", byte(0))
	f.Add("a\n    b", "a\nb", "t", byte(1))
	f.Add("> q: x", "> q:\n\nx", "t", byte(0))
	f.Add("x:\n\ta\n\tb", "x:\n        a\n        b", strings.Repeat("k", 260), byte(2))
	f.Add("a\n    b …cut", "a\nb …cut", "t", byte(0))
	f.Add("a\n    b", "a\nb", "t", byte(3))
	f.Add("a"+strings.Repeat("\n    x", 10923), "a"+strings.Repeat("\nx", 10923), "t", byte(0))
	f.Add("a\n    b", "a\nb", strings.Repeat("k", 253), byte(0))
	f.Add("a\n    b", "a\nb", strings.Repeat("k", 200), byte(0)) // cli#128: mapped evidence keys
	f.Add("a\n    b", "a\nb", strings.Repeat("k", 230), byte(0))
	f.Fuzz(func(t *testing.T, old, cur, key string, shape byte) {
		var o, n any = wsEntry(old), wsEntry(cur)
		switch shape % 6 {
		case 3:
			o = nil
		case 4:
			n = old
		case 5:
			o = wsEntry([]any{old})
		}
		c := wsChange("tool-changed", key, o, n)
		got := WhitespaceOnly([]Change{c})[0]
		swapped := WhitespaceOnly([]Change{wsChange("tool-changed", key, n, o)})[0]
		if got != swapped {
			t.Fatalf("not symmetric: %v vs %v", got, swapped)
		}
		if !got {
			return
		}
		if shape%6 >= 3 || old == cur || len(key) > surface.MaxEvidenceKey-4 || mayBeCut(old) || mayBeCut(cur) {
			t.Fatalf("labelled past a guard: shape %d, key %d bytes, old %q, cur %q", shape%6, len(key), old, cur)
		}
		if err := wsOracle(old, cur); err != "" {
			t.Fatal(err)
		}
		if IsCosmetic(c) {
			t.Fatal("labelled change is cosmetic")
		}
		in := GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Changes: []Change{c}}
		if f := FailingChanges(in); len(f) != 1 {
			t.Fatalf("labelled change does not fail the gate: %v", f)
		}
		ev := wsEvidence("added", surface.RuleDescriptionTruncated, "tools", surface.EvidenceKey(key))
		if WhitespaceOnly([]Change{c, ev})[0] {
			t.Fatal("labelled despite a matching truncation evidence change")
		}
	})
}

// wsOracle checks a labelled pair from its definition, not from dedent: equal line counts; a
// line is whitespace-only (spaces and tabs) on both sides or on neither; text lines are equal
// after line 1's lead and, from line 2, one prefix pair (po, pn), the longest common lead of each
// side's text lines; every removed run is at most maxIndent bytes. "" means it holds.
func wsOracle(old, cur string) string {
	ol, nl := strings.Split(old, "\n"), strings.Split(cur, "\n")
	if len(ol) != len(nl) {
		return fmt.Sprintf("labelled with %d vs %d lines", len(ol), len(nl))
	}
	blank := func(l string) bool { return strings.Trim(l, " \t") == "" }
	lead := func(l string) string { return l[:len(l)-len(strings.TrimLeft(l, " \t"))] }
	common := func(ls []string) (p string, first bool) {
		first = true
		for i := 1; i < len(ls); i++ {
			if blank(ls[i]) {
				continue
			}
			if first {
				p, first = lead(ls[i]), false
				continue
			}
			for !strings.HasPrefix(ls[i], p) {
				p = p[:len(p)-1]
			}
		}
		return p, first
	}
	po, _ := common(ol)
	pn, _ := common(nl)
	if len(po) > maxIndent || len(pn) > maxIndent {
		return fmt.Sprintf("prefixes of %d and %d bytes", len(po), len(pn))
	}
	for i := range ol {
		o, n := ol[i], nl[i]
		switch {
		case blank(o) != blank(n):
			return fmt.Sprintf("line %d blank on one side only: %q vs %q", i, o, n)
		case blank(o):
			if len(o) > maxIndent || len(n) > maxIndent {
				return fmt.Sprintf("line %d: blank run over the bound", i)
			}
		case i == 0:
			if strings.TrimLeft(o, " \t") != strings.TrimLeft(n, " \t") || len(lead(o)) > maxIndent || len(lead(n)) > maxIndent {
				return fmt.Sprintf("line 1 differs beyond its lead: %q vs %q", o, n)
			}
		case o[len(po):] != n[len(pn):]:
			return fmt.Sprintf("line %d differs beyond the prefixes %q, %q: %q vs %q", i, po, pn, o, n)
		}
	}
	return ""
}
