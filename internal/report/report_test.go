package report

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

const (
	pd   = "SURFACE.progressive-discovery"
	pu   = "SURFACE.pagination-unbounded"
	refr = "SURFACE.refresh-needed"
)

func f(id string, sev rules.Severity, line int, ptr, tool string) Finding {
	return FromRule(rules.Rule{ID: id, Severity: sev, Message: "msg " + id, Fix: "fix " + id},
		Location{File: "fastassert.lock", Line: line, Pointer: ptr}, tool)
}

func day(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestFromRule(t *testing.T) {
	got := f(pd, rules.Medium, 3, "viewer/search_tools", "search_tools")
	if got.Engine != "fastassert" || got.ID != pd || got.Severity != rules.Medium || got.Tool != "search_tools" ||
		got.Message != "msg "+pd || got.Fix != "fix "+pd || got.Suppressed {
		t.Fatalf("FromRule = %+v", got)
	}
}

func TestApplyIgnoreTools(t *testing.T) {
	cfg := &config.Config{IgnoreTools: []string{"debug_echo"}}
	in := []Finding{f(pd, rules.High, 1, "viewer/debug_echo", "debug_echo"), f(pu, rules.High, 2, "viewer#/tools", "")}
	out := Apply(in, cfg, day("2026-11-11"))
	if out[0].Severity != rules.Info || out[1].Severity != rules.High {
		t.Fatalf("severities = %v, %v", out[0].Severity, out[1].Severity)
	}
	if in[0].Severity != rules.High {
		t.Error("Apply changed its input")
	}
}

func TestApplySuppression(t *testing.T) {
	cfg := &config.Config{Suppressions: []config.Suppression{
		{Rule: pd, Location: "viewer/search_tools", Reason: "r", Expires: day("2026-11-20")},
	}}
	cases := []struct {
		name  string
		find  Finding
		today string
		want  bool
	}{
		{"on expiry day", f(pd, rules.Medium, 1, "viewer/search_tools", "search_tools"), "2026-11-20", true},
		{"day after expiry", f(pd, rules.Medium, 1, "viewer/search_tools", "search_tools"), "2026-11-21", false},
		{"other pointer", f(pd, rules.Medium, 1, "viewer/load_x", "load_x"), "2026-11-11", false},
		{"other rule", f(refr, rules.Info, 1, "viewer/search_tools", "search_tools"), "2026-11-11", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Apply([]Finding{c.find}, cfg, day(c.today))
			if got[0].Suppressed != c.want {
				t.Fatalf("suppressed = %v, want %v", got[0].Suppressed, c.want)
			}
		})
	}
}

func TestApplyNilConfig(t *testing.T) {
	in := []Finding{f(pd, rules.Medium, 1, "viewer/x", "x")}
	if out := Apply(in, nil, day("2026-11-11")); out[0] != in[0] {
		t.Fatal("nil config changed a finding")
	}
}

func TestExit(t *testing.T) {
	med := f(pd, rules.Medium, 1, "viewer/x", "x")
	crit := f(pu, rules.Critical, 1, "viewer#/tools", "")
	crit.Suppressed = true
	info := f(refr, rules.Info, 1, "viewer/t", "t")
	cases := []struct {
		name   string
		fs     []Finding
		failOn rules.Severity
		want   int
	}{
		{"medium below high", []Finding{med}, rules.High, 0},
		{"medium at medium", []Finding{med}, rules.Medium, 1},
		{"suppressed critical", []Finding{crit}, rules.Low, 0},
		{"info never fails", []Finding{info}, rules.Info, 0},
		{"none", nil, rules.Info, 0},
	}
	for _, c := range cases {
		if got := Exit(c.fs, c.failOn); got != c.want {
			t.Errorf("%s: Exit = %d, want %d", c.name, got, c.want)
		}
	}
	ignored := Apply([]Finding{f(pu, rules.High, 1, "viewer/dbg", "dbg")}, &config.Config{IgnoreTools: []string{"dbg"}}, day("2026-11-11"))
	if got := Exit(ignored, rules.Low); got != 0 {
		t.Errorf("ignored-tool high: Exit = %d, want 0", got)
	}
}

func TestSortStable(t *testing.T) {
	want := []Finding{
		f(pd, rules.Medium, 0, "admin/a", "a"),
		f(pu, rules.High, 4, "viewer#/tools", ""),
		f(pd, rules.Medium, 4, "viewer/a", "a"),
		f(pd, rules.Medium, 4, "viewer/b", "b"),
		f(refr, rules.Info, 9, "viewer/c", "c"),
	}
	got := slices.Clone(want)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a seeded, reproducible test shuffle
	for range 20 {
		r.Shuffle(len(got), func(i, j int) { got[i], got[j] = got[j], got[i] })
		Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("sorted = %+v", got)
		}
	}
}

// wt is WriteText's output: the plain-printer wrapper over WriteTextTo.
func wt(fs []Finding, failOn rules.Severity, all bool) string {
	var buf bytes.Buffer
	WriteText(&buf, fs, failOn, all)
	return buf.String()
}

// wtc is WriteTextTo's output with colour on, spaced as WriteText spaces it (cli#109).
func wtc(fs []Finding, failOn rules.Severity, all bool) string {
	var buf bytes.Buffer
	WriteTextTo(Printer{W: &buf, Color: true, Spacer: &Spacer{}}, fs, failOn, all)
	return buf.String()
}

// groups counts the location lines of each (section heading word, rule ID) in out: lines with
// a four-space indent that are not a fix or cut line.
func groups(out string) map[string]int {
	got := map[string]int{}
	sev, rule := "", ""
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "    fix: "), strings.HasPrefix(l, "    and "):
		case strings.HasPrefix(l, "    "):
			got[sev+"/"+rule]++
		case strings.HasPrefix(l, "  "):
			rule, _, _ = strings.Cut(strings.TrimPrefix(l, "  "), ": ")
		case l != "":
			sev, _, _ = strings.Cut(l, ":")
			rule = ""
		}
	}
	return got
}

const hint = "--all prints the location to suppress\n"

func TestWriteTextFormat(t *testing.T) {
	a := f(pd, rules.Medium, 12, "viewer/search_tools", "search_tools")
	b := f(refr, rules.Info, 0, "viewer/x\x1b[31m##[y", "")
	b.Suppressed = true
	want := "MEDIUM: 1, below failOn high\n" +
		"  SURFACE.progressive-discovery: msg SURFACE.progressive-discovery\n" +
		"    search_tools  fastassert.lock:12  viewer/search_tools\n" +
		"    fix: fix SURFACE.progressive-discovery\n" +
		"\n" +
		"INFO: 1 suppressed\n" +
		"  SURFACE.refresh-needed: msg SURFACE.refresh-needed\n" +
		"    \"x\\x1b[31m\"  fastassert.lock  \"viewer/x\\x1b[31m##\\u005by\"  [suppressed]\n" +
		"    fix: fix SURFACE.refresh-needed\n" +
		"\n" +
		"findings: 2 (critical 0, high 0, medium 1, low 0, info 1), 1 suppressed, 0 at or above high\n"
	if got := wt([]Finding{a, b}, rules.High, true); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestWriteTextSections (cli#109 Task 4): standalone, the findings block starts with its first
// line; one blank line separates each severity section and the fold and summary section; none is
// doubled or trailing.
func TestWriteTextSections(t *testing.T) {
	fs := []Finding{
		f(pu, rules.High, 1, "viewer#/tools", ""),
		f(pd, rules.Medium, 2, "viewer/search_tools", "search_tools"),
		f(refr, rules.Low, 3, "viewer/t", "t"),
		f(refr, rules.Info, 4, "viewer/u", "u"),
	}
	for _, all := range []bool{false, true} {
		for _, out := range []string{wt(fs, rules.High, all), sgr.ReplaceAllString(wtc(fs, rules.High, all), "")} {
			if strings.HasPrefix(out, "\n") || strings.Contains(out, "\n\n\n") || strings.HasSuffix(out, "\n\n") {
				t.Errorf("all=%v: a leading, doubled or trailing blank line:\n%s", all, out)
			}
			var heads []string
			for _, sec := range strings.Split(strings.TrimSuffix(out, "\n"), "\n\n") {
				h, _, _ := strings.Cut(sec, ":")
				heads = append(heads, h)
			}
			want := []string{"HIGH", "MEDIUM", "LOW", "info"}
			if all {
				want = []string{"HIGH", "MEDIUM", "LOW", "INFO", "findings"}
			}
			if !slices.Equal(heads, want) {
				t.Errorf("all=%v: sections %q, want %q:\n%s", all, heads, want, out)
			}
		}
	}
}

func TestWriteTextNothing(t *testing.T) {
	for _, all := range []bool{false, true} {
		if got := wt(nil, rules.High, all); got != "" {
			t.Fatalf("all=%v: printed %q for no findings", all, got)
		}
		if got := wtc(nil, rules.High, all); got != "" {
			t.Fatalf("all=%v colour: printed %q for no findings", all, got)
		}
	}
}

func TestWriteTextCapPerRule(t *testing.T) {
	var fs []Finding
	for i := range 5000 {
		fs = append(fs, f(pd, rules.Medium, 10+i, fmt.Sprintf("viewer/load_%d", i), fmt.Sprintf("load_%d", i)))
	}
	fs = append(fs, f(pu, rules.High, 9000, "viewer#/tools", ""))
	Sort(fs)
	out := wt(fs, rules.High, false)
	if g := groups(out); g["MEDIUM/"+pd] != 20 || g["HIGH/"+pu] != 1 || len(g) != 2 {
		t.Errorf("location lines per group = %v, want 20 progressive-discovery, 1 pagination-unbounded", g)
	}
	if n := strings.Count(out, "    fix: fix "+pd+"\n"); n != 1 {
		t.Errorf("progressive-discovery fix printed %d times, want 1", n)
	}
	for _, s := range []string{
		"HIGH: 1 failing (failOn high)\n  SURFACE.pagination-unbounded: msg SURFACE.pagination-unbounded\n" +
			"    viewer  fastassert.lock:9000  viewer#/tools\n    fix: fix SURFACE.pagination-unbounded\n\n",
		"MEDIUM: 5000, below failOn high\n  SURFACE.progressive-discovery: msg SURFACE.progressive-discovery\n    load_0  fastassert.lock:10\n",
		"    fix: fix SURFACE.progressive-discovery\n    and 4980 more SURFACE.progressive-discovery; --all lists them\n",
		"findings: 5001 (critical 0, high 1, medium 5000, low 0, info 0), 0 suppressed, 1 at or above high\n",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("output lacks %q", s)
		}
	}
	if !strings.HasPrefix(out, "HIGH: ") || !strings.Contains(out, "\n\nMEDIUM: ") {
		t.Errorf("sections not CRITICAL down to LOW:\n%.600s", out)
	}
	all := wt(fs, rules.High, true)
	if g := groups(all); g["MEDIUM/"+pd] != 5000 || strings.Contains(all, " more ") {
		t.Errorf("--all: %d progressive-discovery lines, cut line present %v", g["MEDIUM/"+pd], strings.Contains(all, " more "))
	}
}

// TestWriteTextCountedFirst: a finding that counts lists before suppressed ones of its rule.
// Without --all the 30 suppressed fold into one line and the counted one is listed; with --all
// the counted one is the rule's first location line.
func TestWriteTextCountedFirst(t *testing.T) {
	var fs []Finding
	for i := range 30 {
		x := f(pd, rules.Medium, 10+i, fmt.Sprintf("viewer/load_%d", i), "")
		x.Suppressed = true
		fs = append(fs, x)
	}
	fs = append(fs, f(pd, rules.Medium, 100, "viewer/search_tools", "search_tools"))
	Sort(fs)
	summary := "findings: 31 (critical 0, high 0, medium 31, low 0, info 0), 30 suppressed, 1 at or above medium\n"
	out := wt(fs, rules.Medium, false)
	for _, s := range []string{
		"MEDIUM: 1 failing (failOn medium)\n  SURFACE.progressive-discovery: msg SURFACE.progressive-discovery\n" +
			"    search_tools  fastassert.lock:100\n    fix: fix SURFACE.progressive-discovery\n\n",
		"suppressed: 30 (SURFACE.progressive-discovery 30); --all shows them\n" + hint + summary,
	} {
		if !strings.Contains(out, s) {
			t.Errorf("default output lacks %q:\n%s", s, out)
		}
	}
	all := wt(fs, rules.Medium, true)
	if !strings.HasPrefix(all, "MEDIUM: 1 failing, 30 suppressed (failOn medium)\n  SURFACE.progressive-discovery: msg SURFACE.progressive-discovery\n"+
		"    search_tools  fastassert.lock:100  viewer/search_tools\n    load_0  fastassert.lock:10  viewer/load_0  [suppressed]\n") ||
		!strings.HasSuffix(all, summary) || groups(all)["MEDIUM/"+pd] != 31 {
		t.Errorf("--all: the counted finding is not first:\n%.800s", all)
	}
}

func TestWriteTextInfoSummary(t *testing.T) {
	got := wt([]Finding{f(refr, rules.Info, 1, "viewer/t", "t")}, rules.Info, false)
	if !strings.HasSuffix(got, ", 0 suppressed, 0 at or above info\n") {
		t.Fatalf("summary: %q", got)
	}
}

// TestWriteTextRedacts: a location line carries server text (the pointer), so it is redacted like
// every other stdout line audit prints, with or without colour and --all.
func TestWriteTextRedacts(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("a1B2", 9)
	fs := []Finding{f(pd, rules.Medium, 3, "viewer/load_"+token, "load_"+token)}
	for _, all := range []bool{false, true} {
		for _, got := range []string{wt(fs, rules.High, all), wtc(fs, rules.High, all)} {
			if strings.Contains(got, token) || !strings.Contains(got, "redacted") {
				t.Fatalf("all=%v: token not redacted: %q", all, got)
			}
		}
	}
}

func TestWriteTextDetail(t *testing.T) {
	a := f("MCP02.schema.path-unbounded", rules.High, 3, "r/t#/inputSchema/properties/path", "t")
	a.Detail = "pattern-admits-dotdot"
	want := "HIGH: 1 failing (failOn high)\n" +
		"  MCP02.schema.path-unbounded: msg MCP02.schema.path-unbounded\n" +
		"    t › path  [pattern-admits-dotdot]  fastassert.lock:3\n" +
		"    fix: fix MCP02.schema.path-unbounded\n" +
		"\n" +
		hint +
		"findings: 1 (critical 0, high 1, medium 0, low 0, info 0), 0 suppressed, 1 at or above high\n"
	if got := wt([]Finding{a}, rules.High, false); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	all := "    t › path  [pattern-admits-dotdot]  fastassert.lock:3  r/t#/inputSchema/properties/path\n"
	if got := wt([]Finding{a}, rules.High, true); !strings.Contains(got, all) {
		t.Fatalf("--all lacks %q:\n%s", all, got)
	}
}

const (
	apID = "MCP02.schema.additional-properties"
	usID = "MCP02.schema.unconstrained-string"
)

func TestWriteTextFoldsInfo(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("a1B2", 9)
	var fs []Finding
	for i := range 5000 {
		ptr := fmt.Sprintf("viewer/t_%d\x1b[31m##[x_%s", i, token)
		fs = append(fs, f(apID, rules.Info, 10+i, ptr, "t"), f(usID, rules.Info, 10+i, ptr, "t"))
	}
	fs[0].Suppressed = true
	fs = append(fs,
		f(usID, rules.High, 20000, "viewer/run#/inputSchema/properties/cmd", "run"),
		f(pd, rules.Medium, 20001, "viewer/search_tools", "search_tools"))
	Sort(fs)
	summary := "findings: 10002 (critical 0, high 1, medium 1, low 0, info 10000), 1 suppressed, 1 at or above high\n"

	want := "HIGH: 1 failing (failOn high)\n" +
		"  MCP02.schema.unconstrained-string: msg MCP02.schema.unconstrained-string\n" +
		"    run › cmd  fastassert.lock:20000\n" +
		"    fix: fix MCP02.schema.unconstrained-string\n" +
		"\n" +
		"MEDIUM: 1, below failOn high\n" +
		"  SURFACE.progressive-discovery: msg SURFACE.progressive-discovery\n" +
		"    search_tools  fastassert.lock:20001\n" +
		"    fix: fix SURFACE.progressive-discovery\n" +
		"\n" +
		"info: 10000 hidden (MCP02.schema.additional-properties 5000, MCP02.schema.unconstrained-string 5000); --all shows them\n" +
		hint + summary
	if got := wt(fs, rules.High, false); got != want {
		t.Fatalf("default mode:\ngot:\n%.2000s\nwant:\n%s", got, want)
	}

	out := wt(fs, rules.High, true)
	g := groups(out)
	if g["INFO/"+apID] != 5000 || g["INFO/"+usID] != 5000 || g["HIGH/"+usID] != 1 || g["MEDIUM/"+pd] != 1 {
		t.Errorf("--all location lines = %v", g)
	}
	for _, s := range []string{
		"\nINFO: 9999, 1 suppressed\n",
		"    run › cmd  fastassert.lock:20000  viewer/run#/inputSchema/properties/cmd\n",
		"    search_tools  fastassert.lock:20001  viewer/search_tools\n",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("--all output lacks %q", s)
		}
	}
	for _, bad := range []string{"hidden", " more ", token, "\x1b", "suppressed:", "--all prints"} {
		if strings.Contains(out, bad) {
			t.Errorf("--all output contains %q", bad)
		}
	}
	if !strings.HasSuffix(out, summary) {
		t.Errorf("summary wrong: %q", out[strings.LastIndex(out, "findings:"):])
	}
}

func TestWriteTextFoldCapCountsShownOnly(t *testing.T) {
	var fs []Finding
	for i := range 25 {
		fs = append(fs, f(pd, rules.Medium, 10+i, fmt.Sprintf("viewer/m_%d", i), ""))
	}
	for i := range 3 {
		fs = append(fs, f(pd, rules.Info, 100+i, fmt.Sprintf("viewer/i_%d", i), ""))
	}
	Sort(fs)
	out := wt(fs, rules.High, false)
	if g := groups(out); g["MEDIUM/"+pd] != 20 || len(g) != 1 {
		t.Errorf("default location lines = %v, want 20 medium", g)
	}
	if !strings.Contains(out, "    fix: fix SURFACE.progressive-discovery\n"+
		"    and 5 more SURFACE.progressive-discovery; --all lists them\n"+
		"\n"+
		"info: 3 hidden (SURFACE.progressive-discovery 3); --all shows them\n") {
		t.Errorf("default tail wrong:\n%s", out)
	}
	out = wt(fs, rules.High, true)
	if g := groups(out); g["MEDIUM/"+pd] != 25 || g["INFO/"+pd] != 3 {
		t.Errorf("--all location lines = %v, want 25 medium, 3 info", g)
	}
	if strings.Contains(out, " more ") {
		t.Errorf("--all printed an 'and N more' line:\n%s", out)
	}
}

func TestWriteTextFoldedFormat(t *testing.T) {
	a := f(pd, rules.Medium, 12, "viewer/search_tools", "search_tools")
	b := f(refr, rules.Info, 0, "viewer/x\x1b[31m##[y", "")
	b.Suppressed = true
	want := "MEDIUM: 1, below failOn high\n" +
		"  SURFACE.progressive-discovery: msg SURFACE.progressive-discovery\n" +
		"    search_tools  fastassert.lock:12\n" +
		"    fix: fix SURFACE.progressive-discovery\n" +
		"\n" +
		"info: 1 hidden (SURFACE.refresh-needed 1); --all shows them\n" +
		hint +
		"findings: 2 (critical 0, high 0, medium 1, low 0, info 1), 1 suppressed, 0 at or above high\n"
	if got := wt([]Finding{a, b}, rules.High, false); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestWriteTextFixOnce: a rule's fix prints once per fix group, after its locations; findings
// whose Fix differs (per-detail fixes) form groups in order of first appearance.
func TestWriteTextFixOnce(t *testing.T) {
	var fs []Finding
	for i := range 3 {
		fs = append(fs, f(pd, rules.High, 10+i, fmt.Sprintf("viewer/t_%d", i), ""))
	}
	out := wt(fs, rules.High, false)
	if n := strings.Count(out, "fix:"); n != 1 || !strings.Contains(out, "    t_2  fastassert.lock:12\n    fix: fix "+pd+"\n") {
		t.Errorf("fix lines = %d:\n%s", n, out)
	}

	pid := "MCP02.schema.path-unbounded"
	d := func(line int, tool, detail, fix string) Finding {
		x := f(pid, rules.High, line, "viewer/"+tool+"#/inputSchema/properties/p", tool)
		x.Detail, x.Fix = detail, fix
		return x
	}
	fs = []Finding{d(3, "a", "no-pattern", "fix A"), d(4, "b", "no-prefix", "fix B"), d(5, "c", "no-pattern", "fix A")}
	want := "HIGH: 3 failing (failOn high)\n" +
		"  MCP02.schema.path-unbounded: msg MCP02.schema.path-unbounded\n" +
		"    a › p  [no-pattern]  fastassert.lock:3\n" +
		"    c › p  [no-pattern]  fastassert.lock:5\n" +
		"    fix: fix A\n" +
		"    b › p  [no-prefix]  fastassert.lock:4\n" +
		"    fix: fix B\n" +
		"\n" +
		hint +
		"findings: 3 (critical 0, high 3, medium 0, low 0, info 0), 0 suppressed, 3 at or above high\n"
	if got := wt(fs, rules.High, false); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestWriteTextCapBeforeFixGroups (item 18): the cut to MaxPerRule comes before the grouping
// by fix, so a fix whose findings all fall past the cut is not printed.
func TestWriteTextCapBeforeFixGroups(t *testing.T) {
	var fs []Finding
	for i := range 25 {
		x := f(pd, rules.Medium, 10+i, fmt.Sprintf("viewer/a_%d", i), "")
		x.Fix = "fix A"
		fs = append(fs, x)
	}
	for i := range 5 {
		x := f(pd, rules.Medium, 100+i, fmt.Sprintf("viewer/b_%d", i), "")
		x.Fix = "fix B"
		fs = append(fs, x)
	}
	out := wt(fs, rules.High, false)
	if g := groups(out); g["MEDIUM/"+pd] != 20 || strings.Contains(out, "    b_") {
		t.Errorf("location lines %v, B listed %v", g, strings.Contains(out, "    b_"))
	}
	if strings.Contains(out, "fix B") || strings.Count(out, "    fix: fix A\n") != 1 ||
		!strings.Contains(out, "    fix: fix A\n    and 10 more "+pd+"; --all lists them\n") {
		t.Errorf("output:\n%s", out)
	}
	all := wt(fs, rules.High, true)
	if !strings.Contains(all, "    b_4  fastassert.lock:104  viewer/b_4\n    fix: fix B\n") || groups(all)["MEDIUM/"+pd] != 30 {
		t.Errorf("--all output:\n%s", all)
	}
}

// TestWriteTextInfoNeverFailing (item 17): INFO never fails, so its heading never says failing,
// even with failOn info.
func TestWriteTextInfoNeverFailing(t *testing.T) {
	var fs []Finding
	for i := range 3 {
		fs = append(fs, f(refr, rules.Info, 1+i, fmt.Sprintf("viewer/t_%d", i), ""))
	}
	out := wt(fs, rules.Info, true)
	if !strings.HasPrefix(out, "INFO: 3\n  SURFACE.refresh-needed: ") || strings.Contains(out, "failing") || strings.Contains(out, "failOn") ||
		!strings.HasSuffix(out, ", 0 suppressed, 0 at or above info\n") {
		t.Fatalf("output:\n%s", out)
	}
}

// TestWriteTextAllSuppressed (item 17): a section whose findings are all suppressed reads
// "<n> suppressed" with --all (the 0 failing part dropped); without --all it is not printed and
// the fold line counts them.
func TestWriteTextAllSuppressed(t *testing.T) {
	var fs []Finding
	for i := range 2 {
		x := f(usID, rules.High, 3+i, fmt.Sprintf("viewer/t_%d#/inputSchema/properties/p", i), "")
		x.Suppressed = true
		fs = append(fs, x)
	}
	all := wt(fs, rules.High, true)
	if !strings.HasPrefix(all, "HIGH: 2 suppressed (failOn high)\n") || strings.Contains(all, "failing") || strings.Count(all, "  [suppressed]\n") != 2 {
		t.Errorf("--all output:\n%s", all)
	}
	out := wt(fs, rules.High, false)
	want := "suppressed: 2 (MCP02.schema.unconstrained-string 2); --all shows them\n" +
		"findings: 2 (critical 0, high 2, medium 0, low 0, info 0), 2 suppressed, 0 at or above high\n"
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// TestWriteTextDuplicateLocShowsPointer (item 10): two findings of one rule group whose pointers
// render the same <loc> both print their pointer; a third, distinct one does not.
func TestWriteTextDuplicateLocShowsPointer(t *testing.T) {
	fs := []Finding{
		f(apID, rules.Medium, 3, "viewer/t", "t"),
		f(apID, rules.Medium, 4, "viewer/t#/inputSchema", "t"),
		f(apID, rules.Medium, 5, "viewer/u", "u"),
	}
	out := wt(fs, rules.High, false)
	for _, s := range []string{
		"    t  fastassert.lock:3  viewer/t\n",
		"    t  fastassert.lock:4  viewer/t#/inputSchema\n",
		"    u  fastassert.lock:5\n",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("output lacks %q:\n%s", s, out)
		}
	}
}

// TestWriteTextScopePrefix (item 12): the scope prefix shows for a non-default view, for
// MCP02.roles.* findings, and when the whole finding set (folded ones too) spans two scopes;
// a location with no entry never adds a scope.
func TestWriteTextScopePrefix(t *testing.T) {
	p := "#/inputSchema/properties/p"
	for _, c := range []struct {
		name string
		fs   []Finding
		want string
	}{
		{"one scope", []Finding{f(usID, rules.High, 3, "viewer/t"+p, "t")}, "    t › p  fastassert.lock:3\n"},
		{"view", []Finding{f(usID, rules.High, 3, "viewer@ro/t"+p, "t")}, "    viewer@ro › t › p  fastassert.lock:3\n"},
		{"second scope folded", []Finding{f(usID, rules.High, 3, "viewer/t"+p, "t"), f(apID, rules.Info, 9, "admin/u", "u")},
			"    viewer › t › p  fastassert.lock:3\n"},
		{"roles rule", []Finding{f("MCP02.roles.destructive-visible-low", rules.High, 9, "viewer/drop_table", "drop_table")},
			"    viewer › drop_table  fastassert.lock:9\n"},
		{"bare role adds no scope", []Finding{f(usID, rules.High, 3, "viewer/t"+p, "t"), f("MCP02.roles.role-removed", rules.High, 4, "admin", "")},
			"    t › p  fastassert.lock:3\n"},
		{"bare role has no prefix", []Finding{f("MCP02.roles.role-removed", rules.High, 4, "admin", "")}, "    admin  fastassert.lock:4\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if out := wt(c.fs, rules.High, false); !strings.Contains(out, c.want) {
				t.Fatalf("output lacks %q:\n%s", c.want, out)
			}
		})
	}
}

// TestWriteTextSuppressHint (item 20): the hint prints once when a listed finding can be
// suppressed, never with --all, and not when only role-removed (unsuppressible) is listed.
func TestWriteTextSuppressHint(t *testing.T) {
	fs := []Finding{f(usID, rules.High, 3, "viewer/t", "t"), f(pd, rules.Medium, 4, "viewer/u", "u"), f(apID, rules.Info, 5, "viewer/v", "v")}
	if n := strings.Count(wt(fs, rules.High, false), hint); n != 1 {
		t.Errorf("hint printed %d times, want 1", n)
	}
	if strings.Contains(wt(fs, rules.High, true), "--all prints") {
		t.Error("hint printed with --all")
	}
	// A listed finding of a rule no suppression may name never prints the hint (config.Suppressible).
	for _, id := range []string{"MCP02.roles.role-removed", pu, "GATE.config-loosened", "SURFACE.cross-check-mismatch", "SURFACE.discovery-introduced"} {
		only := []Finding{f(id, rules.High, 4, "admin", ""), f(apID, rules.Info, 5, "viewer/v", "v")}
		if out := wt(only, rules.High, false); strings.Contains(out, "--all prints") {
			t.Errorf("hint printed for %s only:\n%s", id, out)
		}
	}
	mixed := []Finding{f(pu, rules.High, 4, "viewer#/tools", ""), f(usID, rules.Medium, 5, "viewer/t#/inputSchema/properties/p", "t")}
	if n := strings.Count(wt(mixed, rules.High, false), hint); n != 1 {
		t.Errorf("schema finding beside pagination-unbounded: hint printed %d times, want 1", n)
	}
}

// hostileFindings name our own headings and leads in param names and prompt keys, and carry a
// token behind %3D, the boundary the redaction widened in cli#72.
func hostileFindings() []Finding {
	return []Finding{
		f("MCP02.schema.exec-unbounded", rules.High, 5, "viewer/t#/inputSchema/properties/\x1b[31mHIGH: 1 failing", "t"),
		f("MCP03.poison.hidden-unicode", rules.High, 7, "viewer/prompts/\nFAIL:#/description", ""),
		f("MCP02.schema.url-unbounded", rules.Medium, 9, "viewer/t#/inputSchema/properties/k%3D"+ghp(), "t"),
		f(apID, rules.Info, 11, "viewer/\x1b[2mINFO: 1", ""),
	}
}

// ours is our own fix and summary lines for fs, which noForgedLine must not flag.
func ours(fs []Finding, failOn rules.Severity, extra ...string) []string {
	out := slices.Clone(extra)
	for _, x := range fs {
		out = append(out, "    fix: "+x.Fix)
	}
	t := tally(fs, failOn)
	return append(out, fmt.Sprintf("findings: %d (critical %d, high %d, medium %d, low %d, info %d), %d suppressed, %d at or above %s",
		len(fs), t.Sev[rules.Critical], t.Sev[rules.High], t.Sev[rules.Medium], t.Sev[rules.Low], t.Sev[rules.Info], t.Suppressed, t.Failing, failOn))
}

// TestWriteTextHostileServerText: server text that spells a heading, a verdict or a lead is
// quoted and never painted. With colour on, exactly our headings carry SGR, and removing it
// gives the plain output; no token prints.
func TestWriteTextHostileServerText(t *testing.T) {
	fs := hostileFindings()
	for _, c := range []struct {
		all     bool
		painted []string
	}{
		// cli#109 Task 3: pack rule IDs bold, fix: green, the summary bold. MCP02.schema.exec-unbounded
		// is not a pack ID, so its rule line stays plain (fail closed).
		{false, []string{"\x1b[31mHIGH\x1b[0m: 2 failing (failOn high)",
			"    \x1b[32mfix:\x1b[0m fix MCP02.schema.exec-unbounded",
			"  \x1b[1mMCP03.poison.hidden-unicode\x1b[0m: msg MCP03.poison.hidden-unicode",
			"    \x1b[32mfix:\x1b[0m fix MCP03.poison.hidden-unicode",
			"\x1b[33mMEDIUM\x1b[0m: 1, below failOn high",
			"  \x1b[1mMCP02.schema.url-unbounded\x1b[0m: msg MCP02.schema.url-unbounded",
			"    \x1b[32mfix:\x1b[0m fix MCP02.schema.url-unbounded",
			"\x1b[2minfo\x1b[0m: 1 hidden (MCP02.schema.additional-properties 1); --all shows them",
			"\x1b[1mfindings\x1b[0m: 4 (critical 0, high 2, medium 1, low 0, info 1), 0 suppressed, 2 at or above high"}},
		{true, []string{"\x1b[31mHIGH\x1b[0m: 2 failing (failOn high)",
			"    \x1b[32mfix:\x1b[0m fix MCP02.schema.exec-unbounded",
			"  \x1b[1mMCP03.poison.hidden-unicode\x1b[0m: msg MCP03.poison.hidden-unicode",
			"    \x1b[32mfix:\x1b[0m fix MCP03.poison.hidden-unicode",
			"\x1b[33mMEDIUM\x1b[0m: 1, below failOn high",
			"  \x1b[1mMCP02.schema.url-unbounded\x1b[0m: msg MCP02.schema.url-unbounded",
			"    \x1b[32mfix:\x1b[0m fix MCP02.schema.url-unbounded",
			"\x1b[2mINFO\x1b[0m: 1",
			"  \x1b[1mMCP02.schema.additional-properties\x1b[0m: msg MCP02.schema.additional-properties",
			"    \x1b[32mfix:\x1b[0m fix MCP02.schema.additional-properties",
			"\x1b[1mfindings\x1b[0m: 4 (critical 0, high 2, medium 1, low 0, info 1), 0 suppressed, 2 at or above high"}},
	} {
		plain, col := wt(fs, rules.High, c.all), wtc(fs, rules.High, c.all)
		var got []string
		for _, l := range strings.Split(col, "\n") {
			if strings.Contains(l, "\x1b") {
				got = append(got, l)
			}
		}
		if !slices.Equal(got, c.painted) {
			t.Errorf("all=%v: painted lines\n%q\nwant\n%q", c.all, got, c.painted)
		}
		if strings.Contains(sgr.ReplaceAllString(col, ""), "\x1b") {
			t.Errorf("all=%v: an escape outside the closed SGR set: %q", c.all, col)
		}
		if s := sgr.ReplaceAllString(col, ""); s != plain {
			t.Errorf("all=%v: colour minus SGR differs from plain:\n%s\n---\n%s", c.all, s, plain)
		}
		if strings.Contains(col, "ghp_") || strings.Contains(col, ghp()[4:]) {
			t.Errorf("all=%v: token printed: %q", c.all, col)
		}
		heads := []string{"HIGH: 2 failing (failOn high)", "MEDIUM: 1, below failOn high", "INFO: 1",
			"info: 1 hidden (MCP02.schema.additional-properties 1); --all shows them", strings.TrimSuffix(hint, "\n")}
		noForgedLine(t, plain, ours(fs, rules.High, heads...)...)
	}
}

// TestWriteTextToRedactsEscapedToken: a token behind k%3D in a prompt key (escaped into the
// location as escKey does) and in a param name prints redacted through WriteTextTo with colour
// on, with or without --all, and no server text forges a line.
func TestWriteTextToRedactsEscapedToken(t *testing.T) {
	esc := strings.NewReplacer("%", "%25", "~", "~0", "/", "~1", "#", "%23") // poisonrule escKey
	raw := "k%3D" + ghp()
	fs := []Finding{
		f("MCP03.poison.hidden-unicode", rules.High, 4, "viewer/prompts/"+esc.Replace(raw)+"#/description", ""),
		f("MCP02.schema.url-unbounded", rules.High, 6, "viewer/t#/inputSchema/properties/"+raw, "t"),
	}
	for _, all := range []bool{false, true} {
		col := wtc(fs, rules.High, all)
		if strings.Contains(col, "ghp_") || strings.Contains(col, ghp()[4:]) {
			t.Fatalf("all=%v: token printed: %q", all, col)
		}
		// Without --all: the prompt's location and its pointer (a #/description tail always
		// prints), and the param's collapsed location; --all adds the param's pointer.
		want := 3
		if all {
			want = 4
		}
		if n := strings.Count(col, "<redacted:github-token>"); n != want {
			t.Fatalf("all=%v: %d redactions, want %d (every location and pointer): %q", all, n, want, col)
		}
		if !strings.Contains(col, "\x1b[31mHIGH\x1b[0m: 2 failing (failOn high)\n") {
			t.Errorf("all=%v: heading not painted: %q", all, col)
		}
		noForgedLine(t, sgr.ReplaceAllString(col, ""), ours(fs, rules.High, "HIGH: 2 failing (failOn high)", strings.TrimSuffix(hint, "\n"))...)
	}
}

// TestWriteTextLineZero: a location with no line prints the file name alone.
func TestWriteTextLineZero(t *testing.T) {
	out := wt([]Finding{f(pu, rules.High, 0, "viewer#/tools", "")}, rules.High, false)
	if !strings.Contains(out, "\n    viewer  fastassert.lock  viewer#/tools\n") || strings.Contains(out, "fastassert.lock:") {
		t.Fatalf("output:\n%s", out)
	}
}

// TestFailingMatchesTally: Failing is the summary line's count, and Exit is 1 exactly when it is
// above zero, for every severity, suppression and failOn.
func TestFailingMatchesTally(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // G404: a seeded, reproducible test sample
	for range 200 {
		var fs []Finding
		for i := range r.IntN(12) {
			x := f(pd, rules.Severity(r.IntN(5)), i, fmt.Sprintf("viewer/t_%d", i), "")
			x.Suppressed = r.IntN(3) == 0
			fs = append(fs, x)
		}
		for s := rules.Info; s <= rules.Critical; s++ {
			n := Failing(fs, s)
			want := 0
			for _, x := range fs {
				if counts(x, s) {
					want++
				}
			}
			if n != want || n != tally(fs, s).Failing || (n > 0) != (Exit(fs, s) == 1) {
				t.Fatalf("failOn %s: Failing = %d, counts = %d, Exit = %d", s, n, want, Exit(fs, s))
			}
			if out := wt(fs, s, false); len(fs) > 0 && !strings.HasSuffix(out, fmt.Sprintf(", %d at or above %s\n", n, s)) {
				t.Fatalf("summary disagrees with Failing %d: %q", n, out)
			}
		}
	}
}

// TestWriteTextPointerParsesAsSuppression (S4): an --all pointer that displayKey quotes, for a
// dotted param name and a non-ASCII prompt key, pasted into suppressions[].location with its
// quotes, parses to the pointer itself.
func TestWriteTextPointerParsesAsSuppression(t *testing.T) {
	for _, ptr := range []string{
		"viewer/t#/inputSchema/properties/a.b",
		"viewer/prompts/caf\u00e9#/description",
		"viewer/t#/inputSchema/properties/a:", // a trailing ':' breaks a bare YAML scalar
	} {
		out := wt([]Finding{f(usID, rules.High, 3, ptr, "")}, rules.High, true)
		var printed string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "    ") && !strings.HasPrefix(l, "    fix: ") {
				printed = l[strings.LastIndex(l, "  ")+2:]
			}
		}
		if !strings.HasPrefix(printed, `"`) {
			t.Fatalf("%q: pointer not quoted: %q\n%s", ptr, printed, out)
		}
		yaml := "schemaVersion: 1\nsuppressions:\n  - rule: " + usID + "\n    location: " + printed +
			"\n    reason: r\n    expires: 2026-12-01\n"
		cfg, err := config.Parse([]byte(yaml), day("2026-11-17"))
		if err != nil {
			t.Fatalf("%q: %v\n%s", ptr, err, yaml)
		}
		if got := cfg.Suppressions[0].Location; got != ptr {
			t.Fatalf("parsed location %q, want %q", got, ptr)
		}
		if a := Apply([]Finding{f(usID, rules.High, 3, ptr, "")}, cfg, day("2026-11-17")); !a[0].Suppressed {
			t.Fatalf("%q: the pasted suppression does not apply", ptr)
		}
	}
}
