package report

import (
	"bytes"
	"fmt"
	"maps"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/encode"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// sgr matches exactly the SGR sequences the Printer may emit: the closed set of lead styles and
// the reset. Anything else that looks like an escape is a bug.
var sgr = regexp.MustCompile(`\x1b\[(0|1|2|31|1;31|33|34|1;32|32)m`)

func printLine(color bool, lead string, s Style, body string) string {
	var b bytes.Buffer
	Printer{W: &b, Color: color}.Line(lead, s, body)
	return b.String()
}

// TestPrinterBodyCannotPaint: server text in the body can neither colour the terminal, break
// the line, forge a second lead on a new line, nor reach a GitHub workflow command. The coloured
// line is the plain line plus the lead's own SGR pair and nothing else.
func TestPrinterBodyCannotPaint(t *testing.T) {
	body := "\x1b[31mHIGH\x1b[0m: x\n\rFAIL: y ##[error] ::warning::z"
	cases := []struct {
		lead string
		s    Style
		sgr  string
		in   string // the lead's own indent (cli#109 Task 4)
	}{
		{"FAIL", BoldRed, "\x1b[1;31m", ""},
		{"PASS", BoldGreen, "\x1b[1;32m", ""},
		{"ERROR", BoldRed, "\x1b[1;31m", ""},
		{"GATE.config-loosened high", Red, "\x1b[31m", ""},
		{"config info", Dim, "\x1b[2m", ""},
		{"changes", Bold, "\x1b[1m", ""},
		{"findings", Bold, "\x1b[1m", ""},
		{"fix:", Green, "\x1b[32m", "    "},
		{"CRITICAL", BoldRed, "\x1b[1;31m", ""},
		{"HIGH", Red, "\x1b[31m", ""},
		{"MEDIUM", Yellow, "\x1b[33m", ""},
		{"LOW", Blue, "\x1b[34m", ""},
		{"INFO", Dim, "\x1b[2m", ""},
		{"info", Dim, "\x1b[2m", ""},
	}
	for _, c := range cases {
		// Glued to the lead, the body leaves no boundary after it, so nothing is painted.
		if glued := printIndented(true, c.in, c.lead, c.s, body); strings.Contains(glued, "\x1b") {
			t.Errorf("%s: body glued to the lead painted: %q", c.lead, glued)
		}
		// After a separator, as callers write it, only the lead is painted.
		plain := printIndented(false, c.in, c.lead, c.s, ": "+body)
		col := printIndented(true, c.in, c.lead, c.s, ": "+body)
		for name, out := range map[string]string{"plain": plain, "color": col} {
			if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
				t.Errorf("%s %s: want exactly one newline, at the end: %q", c.lead, name, out)
			}
			if strings.Contains(out, "\r") {
				t.Errorf("%s %s: raw CR: %q", c.lead, name, out)
			}
			if strings.Contains(out, "##[") {
				t.Errorf("%s %s: raw ##[: %q", c.lead, name, out)
			}
		}
		if strings.Contains(plain, "\x1b") {
			t.Errorf("%s: plain output has ESC: %q", c.lead, plain)
		}
		want := c.in + c.sgr + c.lead + "\x1b[0m"
		if !strings.HasPrefix(col, want) {
			t.Errorf("%s: coloured line does not start with the lead's SGR pair: %q", c.lead, col)
		}
		if n := strings.Count(col, "\x1b"); n != 2 {
			t.Errorf("%s: want exactly 2 raw ESC bytes (the lead's pair), got %d: %q", c.lead, n, col)
		}
		if got := sgr.ReplaceAllString(col, ""); got != plain {
			t.Errorf("%s: stripped colour line\n got %q\nwant %q", c.lead, got, plain)
		}
	}
}

// TestPrinterLeadNotPrefixFallsBackPlain: SGR is added only around a lead from the closed set,
// with its own style, at the start of the encoded line. Anything else prints exactly as plain.
func TestPrinterLeadNotPrefixFallsBackPlain(t *testing.T) {
	cases := []struct {
		name, lead string
		s          Style
		body       string
	}{
		{"empty lead", "", Bold, "FAIL: x"},
		{"plain style", "FAIL", Plain, ": x"},
		{"lead the encoder rewrites", "::", Bold, "warning::x"},
		{"lead with ##[", "##[", Red, "error]x"},
		{"lead with ESC", "\x1b[31m", Red, "x"},
		{"lead with newline", "HIGH\n", Red, "x"},
		{"lead not in the set", "PASSED", Bold, ": x"},
		{"verdict in its old style", "PASS", Bold, ": x"},
		{"FAIL in PASS's style", "FAIL", BoldGreen, ": x"},
		{"rule ID in another style", "MCP02.schema.path-unbounded", Red, ": x"},
		{"made-up rule ID", "MCP02.schema.x", Bold, ": x"},
		{"fix: in bold", "fix:", Bold, " x"},
		{"gate lead cut short", "GATE.config-loosened", Red, " high: x"},
		{"server text as lead", "read_file", Red, " › path"},
		{"style not the lead's", "HIGH", Yellow, ": x"},
		{"style out of range", "HIGH", Style(200), ": x"},
		{"lowercase high", "high", Red, ": x"},
		{"lead glued to a word", "HIGH", Red, "ER: x"},
	}
	for _, c := range cases {
		col := printLine(true, c.lead, c.s, c.body)
		plain := printLine(false, c.lead, c.s, c.body)
		if col != plain {
			t.Errorf("%s: colour %q != plain %q", c.name, col, plain)
		}
		if strings.Contains(col, "\x1b") {
			t.Errorf("%s: raw ESC: %q", c.name, col)
		}
	}
	// A closed-set lead before a token: the lead is painted and the token redacted.
	tok := "gh" + "p_" + strings.Repeat("a1B2", 9)
	col := printLine(true, "HIGH", Red, ": "+tok)
	if col != "\x1b[31mHIGH\x1b[0m: <redacted:github-token>\n" {
		t.Errorf("lead with a token in the body: %q", col)
	}
}

// TestPrinterPlainEqualsOutLine: with Color off, a line is exactly what writeOne prints for the
// same text: encode.Text(secrets.Redact(lead+body)) and a newline (A8). With Color on, it is the
// same bytes plus the SGR pair.
func TestPrinterPlainEqualsOutLine(t *testing.T) {
	tok := "gh" + "p_" + strings.Repeat("a1B2", 9)
	cases := []struct {
		name, body string
	}{
		{"%3D token", ": r/t#/inputSchema/properties/k%3D" + tok},
		{"tag rune", ": read_file \U000E0041\U000E0042 path"},
		{"##[", ": x ##[error] y"},
	}
	for _, c := range cases {
		want := encode.Text(secrets.Redact("HIGH"+c.body)) + "\n"
		if got := printLine(false, "HIGH", Red, c.body); got != want {
			t.Errorf("%s: plain\n got %q\nwant %q", c.name, got, want)
		}
		col := printLine(true, "HIGH", Red, c.body)
		if got := sgr.ReplaceAllString(col, ""); got != want {
			t.Errorf("%s: stripped colour\n got %q\nwant %q", c.name, got, want)
		}
		if !strings.HasPrefix(col, "\x1b[31mHIGH\x1b[0m") {
			t.Errorf("%s: colour lead: %q", c.name, col)
		}
		if strings.Contains(col, tok) || strings.Contains(col, "##[") || strings.ContainsRune(col, 0xE0041) {
			t.Errorf("%s: unsafe bytes reached the output: %q", c.name, col)
		}
	}
}

// TestPrinterRedactsAcrossLead: redaction runs on the whole line (lead and body joined), never
// on the body alone, so a token is found by the same boundary rule writeOne uses, and painting
// the lead never splits a token from its boundary.
func TestPrinterRedactsAcrossLead(t *testing.T) {
	tok := "gh" + "p_" + strings.Repeat("a1B2", 9)
	for _, color := range []bool{false, true} {
		for _, body := range []string{": " + tok, ":" + tok, " x=" + tok, ": k%3D" + tok, ": \\n" + tok} {
			out := printLine(color, "HIGH", Red, body)
			if strings.Contains(out, tok) || !strings.Contains(out, "<redacted:") {
				t.Errorf("color=%v body %q: token not redacted: %q", color, body, out)
			}
			if want := encode.Text(secrets.Redact("HIGH"+body)) + "\n"; sgr.ReplaceAllString(out, "") != want {
				t.Errorf("color=%v body %q: got %q want %q", color, body, out, want)
			}
		}
	}
	// A lead that forms a token with the body is redacted with it and never painted.
	split := "gh" + "p_"
	var b bytes.Buffer
	Printer{W: &b, Color: true}.Line(split, Red, strings.Repeat("a1B2", 9))
	if strings.Contains(b.String(), "\x1b") || strings.Contains(b.String(), "a1B2a1B2") {
		t.Errorf("token across lead: %q", b.String())
	}
}

func TestSeverityStyle(t *testing.T) {
	want := map[rules.Severity]Style{
		rules.Critical:     BoldRed,
		rules.High:         Red,
		rules.Medium:       Yellow,
		rules.Low:          Blue,
		rules.Info:         Dim,
		rules.Severity(-1): Plain,
		rules.Severity(9):  Plain,
	}
	for sev, s := range want {
		if got := SeverityStyle(sev); got != s {
			t.Errorf("SeverityStyle(%d) = %d, want %d", int(sev), got, s)
		}
	}
}

// cli#109 Task 4: the Spacer prints one blank line before a line or block that opens a new
// section, only after something printed; never a leading, doubled or trailing blank. Value
// copies of a Printer share it.
func TestPrinterSpacer(t *testing.T) {
	var b bytes.Buffer
	p := Printer{W: &b, Spacer: &Spacer{}}
	p.Section()
	p.Section()
	p.Line("", Plain, "a")
	p.Section()
	p.Section()
	p.Line("", Plain, "b")
	q := p
	q.Indented("  ", "", Plain, "c")
	q.Section()
	p.Block([]byte("d\ne\n"))
	p.Line("", Plain, "f")
	p.Section()
	p.Block(nil)
	p.Section()
	if want := "a\n\nb\n  c\n\nd\ne\nf\n"; b.String() != want {
		t.Errorf("got %q want %q", b.String(), want)
	}
}

// A Printer with no Spacer prints no blank line: Section is a no-op.
func TestPrinterNilSpacer(t *testing.T) {
	var b bytes.Buffer
	p := Printer{W: &b}
	p.Section()
	p.Line("", Plain, "a")
	p.Section()
	p.Line("", Plain, "b")
	p.Section()
	p.Block([]byte("c\n"))
	p.Section()
	if want := "a\nb\nc\n"; b.String() != want {
		t.Errorf("got %q want %q", b.String(), want)
	}
}

// A standalone WriteChanges starts with its heading (no leading blank line, cli#109 Task 4).
func TestWriteChangesStandaloneNoLeadingBlank(t *testing.T) {
	for _, failing := range []bool{true, false} {
		got := changesOut([]lock.Change{chg("tool-added", "a")}, allNamed(1, ""), failing, false)
		if strings.HasPrefix(got, "\n") || strings.Contains(got, "\n\n") {
			t.Errorf("failing=%v: %q", failing, got)
		}
	}
}

// --- cli#102 Task 3: displayKey, displayLoc, location lines, WriteChanges ---

// quoted matches one strconv-quoted span; removing every one leaves only our own text.
var quoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// forgeable are the starts of our own lines that server text must never produce: verdicts,
// severity headings, block headings, the status, header and summary lines.
var forgeable = []string{"PASS", "FAIL", "ERROR", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "info",
	"changes", "suppressed:", "findings:", "fastassert.lock:", "audited:", "fix:", "and ", "--all"}

// noForgedLine fails when a line of out, other than those in ours (exact), starts with a
// forgeable word after its indent, or when a line holds a raw control byte.
func noForgedLine(t *testing.T, out string, ours ...string) {
	t.Helper()
	own := map[string]bool{}
	for _, l := range ours {
		own[l] = true
	}
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if strings.ContainsAny(l, "\x1b\r\x00") {
			t.Errorf("raw control byte in %q", l)
		}
		if own[l] {
			continue
		}
		trim := strings.TrimLeft(l, " ")
		for _, w := range forgeable {
			if strings.HasPrefix(trim, w) {
				t.Errorf("line %q starts with %q", l, w)
			}
		}
	}
}

func fnd(id string, line int, ptr string) Finding {
	return Finding{ID: id, Severity: rules.High, Location: Loc(line, ptr)}
}

// locOut prints the location lines of one rule group as Task 4 does: through the Printer.
func locOut(fs []Finding, all bool) string {
	var b bytes.Buffer
	p := Printer{W: &b}
	for _, l := range locationLines(fs, multiScope(fs), all) {
		p.Line("", Plain, l)
	}
	return b.String()
}

func outsideQuotes(s string) string { return quoted.ReplaceAllString(s, "") }

// TestDisplayLocHostileSuppressedName: a param name and a prompt key that spell "[suppressed]"
// are quoted, so the only bare [suppressed] is the real one, under --all too.
func TestDisplayLocHostileSuppressedName(t *testing.T) {
	fs := []Finding{
		fnd("MCP02.schema.exec-unbounded", 7, "r/t#/inputSchema/properties/cmd  [suppressed]"),
		fnd("MCP02.schema.exec-unbounded", 9, "r/prompts/p  [suppressed]#/description"),
		fnd("MCP02.schema.exec-unbounded", 11, "r/u#/inputSchema/properties/x"),
	}
	fs[2].Suppressed = true
	want := "    t › \"cmd  [suppressed]\"  fastassert.lock:7\n" +
		"    prompt \"p  [suppressed]\"  fastassert.lock:9  \"r/prompts/p  [suppressed]#/description\"\n" +
		"    u › x  fastassert.lock:11  [suppressed]\n"
	got := locOut(fs, false)
	if got != want {
		t.Fatalf("default:\n got %q\nwant %q", got, want)
	}
	noForgedLine(t, got)
	wantAll := "    t › \"cmd  [suppressed]\"  fastassert.lock:7  \"r/t#/inputSchema/properties/cmd  [suppressed]\"\n" +
		"    prompt \"p  [suppressed]\"  fastassert.lock:9  \"r/prompts/p  [suppressed]#/description\"\n" +
		"    u › x  fastassert.lock:11  r/u#/inputSchema/properties/x  [suppressed]\n"
	got = locOut(fs, true)
	if got != wantAll {
		t.Fatalf("--all:\n got %q\nwant %q", got, wantAll)
	}
	noForgedLine(t, got)
	if n := strings.Count(outsideQuotes(got), "[suppressed]"); n != 1 {
		t.Fatalf("[suppressed] outside quotes %d times, want 1: %q", n, got)
	}
	for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if strings.Contains(outsideQuotes(l), "[suppressed]") && !strings.Contains(l, "fastassert.lock:11") {
			t.Fatalf("bare [suppressed] on the wrong line: %q", l)
		}
	}
}

// TestDisplayLocHostileDefaultKey: a pointer whose tail spells a lockfile reference is not a
// collapse tail: the entry prints, then the whole pointer, quoted.
func TestDisplayLocHostileDefaultKey(t *testing.T) {
	ptr := "r/t#/inputSchema/properties/p/default/x) fastassert.lock:1"
	for _, all := range []bool{false, true} {
		got := locOut([]Finding{fnd("MCP02.schema.x", 5, ptr)}, all)
		want := "    t  fastassert.lock:5  \"r/t#/inputSchema/properties/p/default/x) fastassert.lock:1\"\n"
		if got != want {
			t.Fatalf("all=%v:\n got %q\nwant %q", all, got, want)
		}
		noForgedLine(t, got)
		for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
			if n := strings.Count(outsideQuotes(l), "fastassert.lock:"); n != 1 {
				t.Fatalf("%d lockfile references outside quotes in %q", n, l)
			}
		}
	}
}

// TestDisplayLocDefsNotCollapsed: a properties chain under $defs is not the tool's parameter.
func TestDisplayLocDefsNotCollapsed(t *testing.T) {
	defs := "r/t#/inputSchema/$defs/evil/properties/path"
	got := locOut([]Finding{fnd("MCP02.schema.path-unbounded", 3, defs)}, false)
	if want := "    t  fastassert.lock:3  r/t#/inputSchema/$defs/evil/properties/path\n"; got != want {
		t.Fatalf("$defs:\n got %q\nwant %q", got, want)
	}
	if strings.Contains(got, "› path") {
		t.Fatalf("$defs collapsed: %q", got)
	}
	got = locOut([]Finding{fnd("MCP02.schema.path-unbounded", 3, "r/t#/inputSchema/properties/path")}, false)
	if want := "    t › path  fastassert.lock:3\n"; got != want {
		t.Fatalf("properties:\n got %q\nwant %q", got, want)
	}
}

// TestDisplayKeyQuotesLongAndRedactsFirst: a long name is quoted whole, never cut; a PEM block
// in a name is redacted before it is quoted, so no key material prints.
func TestDisplayKeyQuotesLongAndRedactsFirst(t *testing.T) {
	long := strings.Repeat("a", 200)
	got := locOut([]Finding{fnd("MCP02.schema.x", 2, "r/t#/inputSchema/properties/"+long)}, false)
	if want := "    t › \"" + long + "\"  fastassert.lock:2\n"; got != want {
		t.Fatalf("long:\n got %q\nwant %q", got, want)
	}
	// Built in parts so no scanner reads a key here.
	pem := strings.Join([]string{"-----BEGIN RSA PRI", "VATE KEY-----\nMIIEpAIBAAKCAQEAsecretmaterial\n-----END RSA PRI", "VATE KEY-----"}, "")
	for _, all := range []bool{false, true} {
		got := locOut([]Finding{fnd("MCP02.schema.x", 2, "r/t#/inputSchema/properties/k"+pem)}, all)
		if strings.Contains(got, "MIIE") || strings.Contains(got, "secretmaterial") || strings.Contains(got, "BEGIN") {
			t.Fatalf("all=%v: key material printed: %q", all, got)
		}
		if !strings.Contains(got, "t › k<redacted:private-key>  fastassert.lock:2") {
			t.Fatalf("all=%v: %q", all, got)
		}
		noForgedLine(t, got)
	}
	if k := parseLoc("r/t#/inputSchema/properties/" + pem).loc; strings.Contains(k, "MIIE") {
		t.Fatalf("parseLoc printed key material: %q", k)
	}
}

// TestDisplayLocRedactsEscapedToken: a raw key k%3D<token> escaped into a location (escKey:
// % to %25) and a param k%3D<token> (escToken leaves %) print no token, with or without --all.
func TestDisplayLocRedactsEscapedToken(t *testing.T) {
	esc := strings.NewReplacer("%", "%25", "~", "~0", "/", "~1", "#", "%23") // poisonrule escKey
	raw := "k%3D" + ghp()
	fs := []Finding{
		fnd("MCP03.poison.hidden-unicode", 4, "r/prompts/"+esc.Replace(raw)+"#/description"),
		fnd("MCP03.poison.hidden-unicode", 6, "r/t#/inputSchema/properties/"+raw),
		fnd("MCP03.poison.hidden-unicode", 8, "r/"+esc.Replace(raw)),
	}
	for _, all := range []bool{false, true} {
		got := locOut(fs, all)
		if strings.Contains(got, ghp()[4:]) || strings.Contains(got, "ghp_") {
			t.Fatalf("all=%v: token printed: %q", all, got)
		}
		if strings.Count(got, "<redacted:github-token>") < 3 {
			t.Fatalf("all=%v: want every location redacted: %q", all, got)
		}
	}
	for _, f := range fs {
		if l := parseLoc(f.Location.Pointer).loc; strings.Contains(l, "ghp_") {
			t.Fatalf("parseLoc(%q).loc = %q", f.Location.Pointer, l)
		}
	}
}

func TestDisplayKey(t *testing.T) {
	for _, s := range []string{"read_file", "get~1x", "k%3Dv", "a-b", strings.Repeat("x", 128)} {
		if got := displayKey(s); got != s {
			t.Errorf("displayKey(%q) = %q, want bare", s, got)
		}
	}
	for _, s := range []string{"a b", "a.b", "a›b", "a)", "a[", "a]", `a"`, "é", "\x1b", "", "a\nb", "a\x7f", "\xff",
		strings.Repeat("x", 129)} {
		if got, want := displayKey(s), strconv.QuoteToASCII(s); got != want {
			t.Errorf("displayKey(%q) = %q, want %q", s, got, want)
		}
	}
}

// TestDisplayLocShapes pins every real pointer shape (item 9).
func TestDisplayLocShapes(t *testing.T) {
	cases := []struct {
		ptr, loc string
		full     bool
	}{
		{"r/t", "t", false},
		{"r@v/t", "t", false},
		{"r/t#/inputSchema", "t", false},
		{"r/t#/inputSchema/properties/a/properties/b", "t › a.b", false},
		{"r/t#/inputSchema/properties/properties", "t › properties", false},
		{"r/t#/inputSchema/properties/a.b", `t › "a.b"`, false},
		{"r/t#/inputSchema/properties/", `t › ""`, false},
		{"r/t#/description", "t", true},
		{"r/t#/annotations/destructiveHint", "t", true},
		{"r/t#/inputSchema/properties/a/items", "t", true},
		{"r/t#/inputSchema/properties", "t", true},
		{"r/t#/outputSchema/properties/a", "t", true},
		{"r/t#", "t", true},
		{"r/prompts/k", "prompt k", false},
		{"r/resources/k#/description", "resource k", true},
		{"r/resources/file:~1~1~1a%23b", "resource file:~1~1~1a%23b", false},
		{"r/tools/k", "k", false},
		{"r/tools/", `""`, false},
		{"r/*", "r › *", false},
		{"r#/tools", "r", true},
		{"r", "r", false},
		{"r@v", "r@v", false},
	}
	for _, c := range cases {
		lp := parseLoc(c.ptr)
		if lp.loc != c.loc || lp.full != c.full {
			t.Errorf("parseLoc(%q) = %q, %v; want %q, %v", c.ptr, lp.loc, lp.full, c.loc, c.full)
		}
	}
	for _, c := range []struct{ ptr, scope string }{{"r/t", "r"}, {"r@v/t#/x", "r@v"}, {"r#/tools", "r"}, {"r", "r"}, {"r/*", "r"}} {
		if got := parseLoc(c.ptr).scope; got != c.scope {
			t.Errorf("parseLoc(%q).scope = %q, want %q", c.ptr, got, c.scope)
		}
	}

	lines := []struct {
		name string
		fs   []Finding
		want string
	}{
		{"one scope, default view", []Finding{fnd("MCP02.schema.x", 3, "r/t#/inputSchema/properties/a")},
			"    t › a  fastassert.lock:3\n"},
		{"view not default", []Finding{fnd("MCP02.schema.x", 3, "r@v/t#/inputSchema/properties/a")},
			"    r@v › t › a  fastassert.lock:3\n"},
		{"two scopes, one only bare", []Finding{fnd("MCP02.schema.x", 3, "a/t"), fnd("MCP02.schema.x", 4, "b"),
			fnd("MCP02.schema.x", 5, "c/*"), fnd("MCP02.schema.x", 6, "d#/tools")},
			"    t  fastassert.lock:3\n    b  fastassert.lock:4\n    c › *  fastassert.lock:5\n    d  fastassert.lock:6  d#/tools\n"},
		{"two entry scopes", []Finding{fnd("MCP02.schema.x", 3, "a/t"), fnd("MCP02.schema.x", 4, "b/prompts/p"), fnd("MCP02.schema.x", 5, "b")},
			"    a › t  fastassert.lock:3\n    b › prompt p  fastassert.lock:4\n    b  fastassert.lock:5\n"},
		{"roles rule", []Finding{fnd("MCP02.roles.gained-visibility", 3, "r/t"), fnd("MCP02.roles.role-removed", 1, "admin")},
			"    r › t  fastassert.lock:3\n    admin  fastassert.lock:1\n"},
		{"detail, no line", []Finding{{ID: "MCP02.schema.x", Detail: "no-host", Location: Location{File: "fastassert.lock", Pointer: "r/t#/inputSchema/properties/u"}}},
			"    t › u  [no-host]  fastassert.lock\n"},
		{"same loc twice prints both pointers", []Finding{fnd("MCP02.schema.x", 3, "r/t#/inputSchema/properties/a"), fnd("MCP02.schema.x", 3, "r/t#/inputSchema/properties/a")},
			"    t › a  fastassert.lock:3  r/t#/inputSchema/properties/a\n    t › a  fastassert.lock:3  r/t#/inputSchema/properties/a\n"},
	}
	for _, c := range lines {
		if got := locOut(c.fs, false); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// TestDisplayLocDepthCapped: a deep chain shows 8 names and an ellipsis, and the line stays small.
func TestDisplayLocDepthCapped(t *testing.T) {
	ptr := "r/t#/inputSchema" + strings.Repeat("/properties/a", 100_000)
	lp := parseLoc(ptr)
	if want := "t › a.a.a.a.a.a.a.a.…"; lp.loc != want || lp.full {
		t.Fatalf("parseLoc = %q, %v; want %q, false", lp.loc, lp.full, want)
	}
	got := locOut([]Finding{fnd("MCP02.schema.x", 3, ptr)}, false)
	if len(got) >= 2048 {
		t.Fatalf("line is %d bytes", len(got))
	}
}

// multiScopeParsed is multiScope as it was before cli#102 final fix 1: every pointer read by
// parseLoc (redacted). The test oracle for the cheap head-only version.
func multiScopeParsed(fs []Finding) bool {
	first, seen := "", false
	for _, f := range fs {
		lp := parseLoc(f.Location.Pointer)
		if !lp.entry {
			continue
		}
		if !seen {
			first, seen = lp.scope, true
		} else if lp.scope != first {
			return true
		}
	}
	return false
}

// TestMultiScopeMatchesParseLoc: multiScope reads the raw head and gives parseLoc's answer on
// every shape (they differ only when two different secret-shaped roles redact to one marker).
func TestMultiScopeMatchesParseLoc(t *testing.T) {
	ptrs := [][]string{
		{"r/t#/inputSchema/properties/a"},
		{"r@v/t#/inputSchema/properties/a"},
		{"a/t", "b", "c/*", "d#/tools"},
		{"a/t", "b/prompts/p", "b"},
		{"r/t", "admin"},
		{"r/t", "r@v/t"},
		{"r/t", "r/prompts/p#/description", "r/resources/file:~1~1~1a%23b", "r/tools/k"},
		{"r/t#/inputSchema/properties/" + ghp(), "s/" + ghp()},
		{"r/" + ghp(), "r/tools/k%3D" + ghp()},
		{"r", "s", "t/*", "u#/x/y"},
		{"r/t", "r/tools/", "s#/a/b"},
		{"r/", "s/"},
		{},
	}
	for _, ps := range ptrs {
		fs := make([]Finding, len(ps))
		for i, p := range ps {
			fs[i] = fnd("MCP02.schema.x", i+1, p)
		}
		if got, want := multiScope(fs), multiScopeParsed(fs); got != want {
			t.Errorf("multiScope(%q) = %v, want %v", ps, got, want)
		}
	}
}

// TestMultiScopeDoesNotRedact: multiScope prints nothing, so it must not redact every pointer of
// every (folded) finding: on long secret-shaped names it allocates nothing.
func TestMultiScopeDoesNotRedact(t *testing.T) {
	name := "sk-proj-" + strings.Repeat("A1b2", 256) // 1 KiB, openai-key shaped
	fs := make([]Finding, 64)
	for i := range fs {
		fs[i] = fnd("MCP02.schema.unconstrained-string", i+1, "r/"+name+"#/inputSchema/properties/"+name)
		fs[i].Severity = rules.Info
	}
	if secrets.Redact(fs[0].Location.Pointer) == fs[0].Location.Pointer {
		t.Fatal("test name is not secret-shaped")
	}
	if n := testing.AllocsPerRun(10, func() { _ = multiScope(fs) }); n != 0 {
		t.Fatalf("multiScope allocated %v times per run, want 0", n)
	}
}

// TestDisplayKeyQuotesOwnLeads: a name that starts with one of our own line words ("fix:",
// "and ") is quoted, so a location or change line can never pose as a fix or cut line.
func TestDisplayKeyQuotesOwnLeads(t *testing.T) {
	for _, s := range []string{"fix:nothing-to-do", "fix:", "and more", "and "} {
		if got, want := displayKey(s), strconv.QuoteToASCII(s); got != want {
			t.Errorf("displayKey(%q) = %q, want %q", s, got, want)
		}
	}
	for _, s := range []string{"fix", "fixer", "prefix:x", "android", "band"} {
		if got := displayKey(s); got != s {
			t.Errorf("displayKey(%q) = %q, want bare", s, got)
		}
	}
	for _, all := range []bool{false, true} {
		got := locOut([]Finding{
			fnd("MCP03.poison.tool-name-invalid", 3, "r/tools/fix:nothing-to-do"),
			fnd("MCP02.schema.x", 4, "r/fix:x#/inputSchema/properties/fix:y"),
		}, all)
		if !strings.Contains(got, `    "fix:nothing-to-do"  fastassert.lock:3`) {
			t.Fatalf("all=%v: %q", all, got)
		}
		noForgedLine(t, got)
	}
	got := changesOut([]lock.Change{chg("evidence-added", "fix:nothing-to-do"), chg("tool-added", "fix:x")}, allNamed(2, ""), false, true)
	if !strings.Contains(got, `added "fix:x"`) || !strings.Contains(got, `added "fix:nothing-to-do"`) {
		t.Fatalf("change lines not quoted: %q", got)
	}
	noForgedLine(t, got, "changes not failing: 2; fastassert lock --update refreshes them")
}

func chg(kind, key string, fields ...string) lock.Change {
	return lock.Change{Kind: kind, Role: "viewer", View: "default", Key: key, Fields: fields}
}

func changesOut(cs []lock.Change, named []lock.NamedChange, failing, all bool) string {
	var b bytes.Buffer
	WriteChanges(Printer{W: &b}, cs, named, failing, all)
	return b.String()
}

func allNamed(n int, class string) []lock.NamedChange {
	out := make([]lock.NamedChange, n)
	for i := range out {
		out[i] = lock.NamedChange{Index: i, Class: class}
	}
	return out
}

func TestWriteChangesGrouped(t *testing.T) {
	cs := []lock.Change{
		chg("tool-removed", "export_csv"),
		chg("tool-changed", "get_page", "description"),
		chg("tool-added", "list_tags"),
		chg("tool-changed", "read_file", "inputSchema", "annotations"),
		chg("tool-changed", "save_page", "inputSchema"),
	}
	want := "changes: 5 fail the gate\n" +
		"  viewer: 3 changed, 1 added, 1 removed\n" +
		"    changed get_page: description\n" +
		"    changed read_file: inputSchema, annotations\n" +
		"    changed save_page: inputSchema\n" +
		"    added list_tags\n" +
		"    removed export_csv\n"
	if got := changesOut(cs, allNamed(5, ""), true, false); got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
	if got := changesOut(cs, nil, true, false); got != "" {
		t.Fatalf("no named change printed %q", got)
	}

	// Changes with no entry come first; prompts and resources are labelled; evidence last.
	mixed := []lock.Change{
		{Kind: "method-changed"},
		{Kind: "role-added", Role: "ops"},
		{Kind: "evidence-removed", Role: "viewer", View: "default", Key: "e1"},
		{Kind: "prompt-changed", Role: "viewer", View: "default", Key: "greet", Fields: []string{"arguments"}},
		{Kind: "resource-added", Role: "viewer", View: "ro", Key: "file:~1~1~1a"},
		{Kind: "role-removed", Role: "admin"},
		{Kind: "roles-reordered"},
		{Kind: "server-changed"},
		{Kind: "evidence-added", Role: "viewer", View: "default", Key: "e2"},
		{Kind: "tool-changed", Role: "viewer", View: "default", Key: "t"},
	}
	want = "changes: 10 fail the gate\n" +
		"  method changed\n" +
		"  role added ops\n" +
		"  role removed admin\n" +
		"  roles reordered\n" +
		"  server changed\n" +
		"  viewer: 2 changed, 2 evidence\n" +
		"    changed prompt greet: arguments\n" +
		"    changed t\n" +
		"    evidence added e2\n" +
		"    evidence removed e1\n" +
		"  viewer@ro: 1 added\n" +
		"    added resource file:~1~1~1a\n"
	if got := changesOut(mixed, allNamed(len(mixed), ""), true, false); got != want {
		t.Fatalf("mixed:\n got %q\nwant %q", got, want)
	}
}

func TestWriteChangesNonFailingTagged(t *testing.T) {
	cs := []lock.Change{chg("tool-added", "list_tags"), chg("tool-changed", "read_file", "inputSchema")}
	named := []lock.NamedChange{{Index: 1, Class: "cosmetic"}, {Index: 0, Class: "volatile"}}
	want := "changes not failing: 2; fastassert lock --update refreshes them\n" +
		"  viewer: 1 changed, 1 added\n" +
		"    changed read_file: inputSchema (cosmetic)\n" +
		"    added list_tags (volatile)\n"
	if got := changesOut(cs, named, false, false); got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
}

func TestWriteChangesCap(t *testing.T) {
	var cs []lock.Change
	for i := range 71 {
		cs = append(cs, chg("tool-added", fmt.Sprintf("t%02d", i)))
	}
	got := changesOut(cs, allNamed(71, ""), true, false)
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if n := strings.Count(got, "    added t"); n != 20 {
		t.Fatalf("%d entry lines, want 20: %q", n, got)
	}
	if last := lines[len(lines)-1]; last != "  and 51 more changes; --all lists them" {
		t.Fatalf("last line %q", last)
	}
	if lines[1] != "  viewer: 71 added" || !strings.Contains(got, "    added t19\n") || strings.Contains(got, "t20") {
		t.Fatalf("cap cut the wrong lines: %q", got)
	}
	all := changesOut(cs, allNamed(71, ""), true, true)
	if n := strings.Count(all, "    added t"); n != 71 || strings.Contains(all, "more changes") {
		t.Fatalf("--all: %d entry lines: %q", n, all)
	}

	// 15 roles and 10 tool changes: 15 role lines, then one header and 5 entry lines; a scope
	// past the cap gets no header.
	cs = nil
	for i := range 15 {
		cs = append(cs, lock.Change{Kind: "role-added", Role: fmt.Sprintf("r%02d", i)})
	}
	for i := range 10 {
		cs = append(cs, chg("tool-changed", fmt.Sprintf("t%02d", i), "description"))
	}
	cs = append(cs, lock.Change{Kind: "tool-added", Role: "other", View: "default", Key: "x"})
	got = changesOut(cs, allNamed(len(cs), ""), true, false)
	if n := strings.Count(got, "  role added r"); n != 15 {
		t.Fatalf("%d role lines: %q", n, got)
	}
	if n := strings.Count(got, "    changed t"); n != 5 {
		t.Fatalf("%d entry lines: %q", n, got)
	}
	if strings.Count(got, "  viewer: 10 changed\n") != 1 || strings.Contains(got, "other") {
		t.Fatalf("headers: %q", got)
	}
	if !strings.HasSuffix(got, "    changed t04: description\n  and 6 more changes; --all lists them\n") {
		t.Fatalf("tail: %q", got)
	}
	all = changesOut(cs, allNamed(len(cs), ""), true, true)
	if strings.Count(all, "    changed t") != 10 || !strings.Contains(all, "  other: 1 added\n    added x\n") {
		t.Fatalf("--all: %q", all)
	}
}

func TestWriteChangesEvidenceOnlyScope(t *testing.T) {
	cs := []lock.Change{{Kind: "evidence-added", Role: "viewer", View: "default", Key: "search_tools"}}
	want := "changes: 1 fail the gate\n  viewer: 1 evidence\n    evidence added search_tools\n"
	if got := changesOut(cs, allNamed(1, ""), true, false); got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
}

func TestWriteChangesRedactsKeys(t *testing.T) {
	cs := []lock.Change{
		chg("tool-changed", "k%3D"+ghp(), "f:"+ghp(), "x-"+ghp()),
		chg("prompt-added", "k%253D"+ghp()),
		{Kind: "evidence-removed", Role: "viewer", View: "default", Key: "e=" + ghp()},
	}
	for _, all := range []bool{false, true} {
		got := changesOut(cs, allNamed(len(cs), ""), true, all)
		noForgedLine(t, got, "changes: 3 fail the gate")
		if strings.Contains(got, "ghp_") || strings.Contains(got, ghp()[4:]) {
			t.Fatalf("token printed: %q", got)
		}
		if strings.Count(got, "<redacted:github-token>") != 5 {
			t.Fatalf("want 5 redactions: %q", got)
		}
	}
}

func TestWriteChangesHostileNames(t *testing.T) {
	names := []string{"a\x1b[31mHIGH", "a\nFAIL: x", "a›b", "a: b", "\nchanges: 1 fail the gate"}
	var cs []lock.Change
	for _, n := range names {
		cs = append(cs, chg("tool-changed", n, n), chg("evidence-added", n))
	}
	got := changesOut(cs, allNamed(len(cs), ""), true, false)
	for _, n := range names {
		q := strconv.QuoteToASCII(n)
		if !strings.Contains(got, "    changed "+q+": "+q+"\n") || !strings.Contains(got, "    evidence added "+q+"\n") {
			t.Errorf("%q not quoted: %q", n, got)
		}
	}
	noForgedLine(t, got, "changes: 10 fail the gate")
	if n := strings.Count(got, "\n"); n != 1+1+10 { // heading, scope header, 10 lines (no leading blank, cli#109)
		t.Fatalf("%d lines, want 12: %q", n, got)
	}
}

func TestWriteChangesFieldsCapped(t *testing.T) {
	var fields []string
	for i := range 30 {
		fields = append(fields, fmt.Sprintf("f%02d", i))
	}
	got := changesOut([]lock.Change{chg("tool-changed", "t", fields...)}, allNamed(1, ""), true, false)
	want := "    changed t: f00, f01, f02, f03, f04, f05, f06, f07, +22 more\n"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("\n got %q\nwant suffix %q", got, want)
	}
}

// TestDisplayScopeHostile: a scope is quoted as displayKey quotes a key, so a role
// that spells our own line words, "[suppressed]" or " › " cannot pose as structure. Roles and
// views are ValidID-checked at decode, so only this package's callers can pass such a string.
func TestDisplayScopeHostile(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"viewer", "viewer"},
		{"viewer@ro", "viewer@ro"},
		{"fix: x", `"fix: x"`},
		{"r@v w", `r@"v w"`},
		{"a \u203a b@v", `"a \u203a b"@v`},
	} {
		if got := displayScope(c.in); got != c.want {
			t.Errorf("displayScope(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	for _, c := range []struct{ id, ptr, want string }{
		{"MCP02.roles.role-removed", "fix: x", `    "fix: x"  fastassert.lock:3`},
		{"MCP02.roles.role-removed", "and 1 more", `    "and 1 more"  fastassert.lock:3`},
		{"MCP02.schema.x", "fix: x/*", `    "fix: x" › *  fastassert.lock:3`},
		{"MCP02.roles.gained-visibility", "r  [suppressed]/t", `    "r  [suppressed]" › t  fastassert.lock:3`},
		{"MCP02.roles.gained-visibility", "a \u203a b/tool", `    "a \u203a b" › tool  fastassert.lock:3`},
		{"MCP02.roles.gained-visibility", "and 1 more@v/t", `    "and 1 more"@v › t  fastassert.lock:3`},
	} {
		for _, all := range []bool{false, true} {
			got := locOut([]Finding{fnd(c.id, 3, c.ptr)}, all)
			if !strings.HasPrefix(got, encode.Text(c.want)) {
				t.Errorf("%q all=%v:\n got %q\nwant prefix %q", c.ptr, all, got, c.want)
			}
			noForgedLine(t, got)
			if strings.Contains(outsideQuotes(got), "[suppressed]") || strings.Count(outsideQuotes(got), "›") > 1 {
				t.Errorf("%q all=%v: structure outside quotes: %q", c.ptr, all, got)
			}
		}
	}
}

// TestWriteChangesHostileScope: a change scope prints through displayScope, and
// changes are grouped by the redacted scope, so two roles that redact alike share one header.
func TestWriteChangesHostileScope(t *testing.T) {
	other := "gh" + "p_" + strings.Repeat("Z9y8", 9)
	cs := []lock.Change{
		{Kind: "tool-added", Role: "fix: x", View: "default", Key: "t"},
		{Kind: "tool-added", Role: "and 1 more", View: "default", Key: "t"},
		{Kind: "tool-added", Role: "r  [suppressed]", View: "default", Key: "t"},
		{Kind: "tool-added", Role: "a \u203a b", View: "v w", Key: "t"},
		{Kind: "tool-added", Role: "x-" + ghp(), View: "default", Key: "t1"},
		{Kind: "tool-added", Role: "x-" + other, View: "default", Key: "t2"},
	}
	for _, all := range []bool{false, true} {
		got := changesOut(cs, allNamed(len(cs), ""), true, all)
		want := "changes: 6 fail the gate\n" +
			"  \"fix: x\": 1 added\n    added t\n" +
			"  \"and 1 more\": 1 added\n    added t\n" +
			"  \"r  [suppressed]\": 1 added\n    added t\n" +
			"  \"a \\u203a b\"@\"v w\": 1 added\n    added t\n" +
			"  x-<redacted:github-token>: 2 added\n    added t1\n    added t2\n"
		if got != want {
			t.Fatalf("all=%v:\n got %q\nwant %q", all, got, want)
		}
		noForgedLine(t, got, "changes: 6 fail the gate")
		if strings.Contains(outsideQuotes(got), "[suppressed]") {
			t.Fatalf("bare [suppressed]: %q", got)
		}
	}
}

// TestDisplayKeyTrailingColon: a name ending in ':' is quoted (a bare one breaks
// YAML when pasted as a suppression location); a ':' inside a name stays bare.
func TestDisplayKeyTrailingColon(t *testing.T) {
	for _, s := range []string{"a:", ":", "viewer/t#/inputSchema/properties/a:"} {
		if got, want := displayKey(s), strconv.QuoteToASCII(s); got != want {
			t.Errorf("displayKey(%q) = %q, want %q", s, got, want)
		}
	}
	for _, s := range []string{"file:~1~1~1a", "a:b", "prefix:x"} {
		if got := displayKey(s); got != s {
			t.Errorf("displayKey(%q) = %q, want bare", s, got)
		}
	}
}

// TestWriteChangesPaginationEvidence: SURFACE.pagination-unbounded evidence has no
// key; its line names the listing kind and the rule, not an empty quoted key.
func TestWriteChangesPaginationEvidence(t *testing.T) {
	ev := surface.Evidence{RuleID: surface.RulePaginationUnbounded, Kind: "tools"}
	hostile := surface.Evidence{RuleID: surface.RulePaginationUnbounded, Kind: "fix: x-" + ghp()}
	cs := []lock.Change{
		{Kind: "evidence-added", Role: "viewer", View: "default", New: ev},
		{Kind: "evidence-removed", Role: "viewer", View: "default", Old: ev},
		{Kind: "evidence-added", Role: "viewer", View: "default", New: hostile},
		{Kind: "evidence-added", Role: "viewer", View: "default"}, // no evidence value: as before
	}
	got := changesOut(cs, allNamed(len(cs), ""), true, true)
	want := "changes: 4 fail the gate\n  viewer: 4 evidence\n" +
		"    evidence added tools (pagination-unbounded)\n" +
		"    evidence added \"fix: x-<redacted:github-token>\" (pagination-unbounded)\n" +
		"    evidence added \"\"\n" +
		"    evidence removed tools (pagination-unbounded)\n"
	if got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
	noForgedLine(t, got, "changes: 4 fail the gate")
}

// cli#109 Task 3: packID is exactly the embedded pack's rule IDs, so only a rule ID we wrote can
// be painted on a rule line.
func TestPackID(t *testing.T) {
	pack, err := rules.Core()
	if err != nil || len(pack) == 0 {
		t.Fatalf("rules.Core: %d rules, %v", len(pack), err)
	}
	for id := range pack {
		if !packID(id) {
			t.Errorf("packID(%q) = false", id)
		}
	}
	for _, id := range []string{"MCP02.schema.x", "", "HIGH", "fix:", "GATE.config-loosened", "mcp02.schema.path-unbounded",
		"MCP02.schema.path-unbounded ", "MCP02.schema.path-unbounded\x1b"} {
		if packID(id) {
			t.Errorf("packID(%q) = true", id)
		}
	}
}

// printWith is printIndented with the closed set given (the hostile test's seam).
func printWith(set map[string]leadAt, color bool, indent, lead string, s Style, body string) string {
	var b bytes.Buffer
	Printer{W: &b, Color: color}.write(set, indent, lead, s, body)
	return b.String()
}

func printIndented(color bool, indent, lead string, s Style, body string) string {
	var b bytes.Buffer
	Printer{W: &b, Color: color}.Indented(indent, lead, s, body)
	return b.String()
}

// cli#109 Task 3: Indented paints a rule ID (Bold, in the pack) or a closed-set lead in its own
// style after an indent of spaces; the plain line is encode.Text(secrets.Redact(indent+lead+body)).
func TestPrinterIndented(t *testing.T) {
	cases := []struct {
		indent, lead string
		s            Style
		body, want   string
	}{
		{"  ", "MCP02.schema.path-unbounded", Bold, ": a path the tool reads", "  \x1b[1mMCP02.schema.path-unbounded\x1b[0m: a path the tool reads\n"},
		{"  ", "SURFACE.progressive-discovery", Bold, ": m", "  \x1b[1mSURFACE.progressive-discovery\x1b[0m: m\n"},
		{"    ", "fix:", Green, " pin the schema", "    \x1b[32mfix:\x1b[0m pin the schema\n"},
		{"    ", "fix:", Green, "", "    \x1b[32mfix:\x1b[0m\n"},
		{"", "HIGH", Red, ": 1", "\x1b[31mHIGH\x1b[0m: 1\n"},
	}
	for _, c := range cases {
		col := printIndented(true, c.indent, c.lead, c.s, c.body)
		if col != c.want {
			t.Errorf("%q %q: got %q want %q", c.indent, c.lead, col, c.want)
		}
		plain := printIndented(false, c.indent, c.lead, c.s, c.body)
		if want := encode.Text(secrets.Redact(c.indent+c.lead+c.body)) + "\n"; plain != want || sgr.ReplaceAllString(col, "") != plain {
			t.Errorf("%q %q: plain %q, stripped %q, want %q", c.indent, c.lead, plain, sgr.ReplaceAllString(col, ""), want)
		}
	}
	// A token in the body is redacted on the whole line; the lead is still painted.
	tok := "gh" + "p_" + strings.Repeat("a1B2", 9)
	if got := printIndented(true, "    ", "fix:", Green, " "+tok); got != "    \x1b[32mfix:\x1b[0m <redacted:github-token>\n" {
		t.Errorf("fix with a token: %q", got)
	}
}

// cli#109 Task 3, hostile: a lead outside the closed set or the pack, a style not its own, an
// indent that is not spaces, a body glued to the lead, or a lead the encoder rewrites all print
// exactly as plain.
func TestPrinterIndentedHostile(t *testing.T) {
	// A test-only closed set adds a lead holding a byte encode.Text escapes: its encoded line
	// never starts with the lead, so it falls back to plain. The set is a copy passed in, so the
	// package's own set is never mutated.
	set := maps.Clone(leads)
	set["fi\x1bx:"] = leadAt{"    ", Green}
	cases := []struct {
		name, indent, lead string
		s                  Style
		body               string
	}{
		{"severity lead under Bold", "  ", "HIGH", Bold, ": x"},
		{"made-up rule ID", "  ", "MCP02.schema.x", Bold, ": x"},
		{"server text as rule ID", "  ", "read_file", Bold, ": x"},
		{"tab indent", "\t", "MCP02.schema.path-unbounded", Bold, ": x"},
		{"tab indent, fix", "\t", "fix:", Green, " x"},
		{"indent with a letter", "  a ", "fix:", Green, " x"},
		{"indent with ESC", "\x1b[31m", "fix:", Green, " x"},
		{"rule ID in Dim", "  ", "MCP02.schema.path-unbounded", Dim, ": x"},
		{"fix: in Red", "    ", "fix:", Red, " x"},
		{"plain style", "    ", "fix:", Plain, " x"},
		{"body glued to the rule ID", "  ", "MCP02.schema.path-unbounded", Bold, "x: y"},
		{"body glued to fix:", "    ", "fix:", Green, "\x1b[31mHIGH"},
		{"lead the encoder rewrites", "    ", "fi\x1bx:", Green, " y"},
		{"empty lead", "  ", "", Bold, "MCP02.schema.path-unbounded: x"},
		// cli#109 Task 4: each closed-set lead paints only at its own indent; a pack rule ID only
		// at two spaces.
		{"severity at four spaces", "    ", "HIGH", Red, ": x"},
		{"severity at two spaces", "  ", "HIGH", Red, ": x"},
		{"verdict at two spaces", "  ", "FAIL", BoldRed, ": x"},
		{"summary at four spaces", "    ", "findings", Bold, ": x"},
		{"fix: at column 0", "", "fix:", Green, " x"},
		{"fix: at two spaces", "  ", "fix:", Green, " x"},
		{"fix: at six spaces", "      ", "fix:", Green, " x"},
		{"rule ID at column 0", "", "MCP02.schema.path-unbounded", Bold, ": x"},
		{"rule ID at four spaces", "    ", "MCP02.schema.path-unbounded", Bold, ": x"},
		{"test lead at column 0", "", "fi\x1bx:", Green, " y"},
	}
	for _, c := range cases {
		col := printWith(set, true, c.indent, c.lead, c.s, c.body)
		plain := printWith(set, false, c.indent, c.lead, c.s, c.body)
		if col != plain || strings.Contains(col, "\x1b") {
			t.Errorf("%s: colour %q, plain %q", c.name, col, plain)
		}
	}
}
