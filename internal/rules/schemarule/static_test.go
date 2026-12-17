package schemarule

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The fix lines of cli#83, verbatim from the rule pack.
const (
	naFix      = `Simplify the schema: fewer or smaller $refs, valid keywords, and a pattern Go's RE2 accepts (no lookaround, no \p classes, repeat counts of 1000 or less)`
	repeatFix  = `Keep repeat counts at 1000 or less, multiplied through nested groups, with min not above max; put a length limit in maxLength`
	usFix      = `Add an enum, a pattern Go's RE2 accepts (for an ID, its exact format; repeat counts of 1000 or less, no lookaround) or maxLength, or stop accepting free text there`
	usBadPatFx = `The pattern cannot be checked: keep repeat counts at 1000 or less and avoid lookaround, or put the bound in maxLength`
	usBudgetFx = `Too many distinct patterns to check in one run; this one was not checked, so the parameter counts as unconstrained`
)

// fx is a finding with its fix.
type fx struct{ ID, Sev, Detail, Pointer, Fix string }

// withFix also checks that RuleFix is the rule's own default fix, so a per-detail fix never
// overwrites it (fix round 2).
func withFix(t *testing.T, fs []report.Finding) []fx {
	t.Helper()
	pack := corePack(t)
	out := []fx{}
	for _, f := range fs {
		if f.RuleFix != pack[f.ID].Fix {
			t.Errorf("%s: RuleFix = %q, want the rule's fix %q", f.ID, f.RuleFix, pack[f.ID].Fix)
		}
		out = append(out, fx{f.ID, f.Severity.String(), f.Detail, f.Location.Pointer, f.Fix})
	}
	return out
}

// prop1 is a tool with one closed property name holding a string with pattern p (JSON-escaped).
func prop1(name, p string) string {
	return tool(closed(`"` + name + `":{"type":"string","pattern":"` + p + `"}`))
}

// TestNotAnalyzableDetail: Go's repeat limit gets its own detail and fix line; other refusals
// keep pattern-unanalysable and the default fix; patterns at the limit are analysed (cli#83).
func TestNotAnalyzableDetail(t *testing.T) {
	ptr := root + "/properties/path"
	na := func(detail, fix string) []fx { return []fx{{idNA, "high", detail, ptr, fix}} }
	cases := []struct {
		name, pattern string
		want          []fx // nil: no findings at all
	}{
		{"count over 1000", `^[^\\x00-\\x1f\\x7f]{1,4096}$`, na("repeat-limit", repeatFix)},
		{"nested product 1024", `(?:a{1,64}/){0,16}`, na("repeat-limit", repeatFix)},
		{"min above max", `a{2,1}`, na("repeat-limit", repeatFix)},
		// A4: the dotdot idiom is stripped by a parse that also meets the repeat limit.
		{"idiom with a big repeat", `^/srv/data/(?!.*\\.\\.)[a-z./]{1,1001}$`, na("repeat-limit", repeatFix)},
		{"lookbehind", `^(?<=a)b$`, na("pattern-unanalysable", naFix)},
		{"unicode class", `^\\p{L}+$`, na("pattern-unanalysable", naFix)},
		// Fix round 2: portable wins over the repeat limit behind the idiom, as without it.
		{"idiom, unicode class and a big repeat", `^/srv/data/(?!.*\\.\\.)\\p{L}{1,1001}$`, na("pattern-unanalysable", naFix)},
		// Boundaries: bounded path patterns at the limit give no finding of any rule.
		{"nested product 1000", `^/srv/data/(a{1,500}){0,2}$`, nil},
		{"count 1000", `^/srv/data/a{1,1000}$`, nil},
		// T2: the idiom on a path stays bounded.
		{"path idiom", `^/srv/data/(?!.*\\.\\.)[a-z./]+$`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := withFix(t, checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", prop1("path", c.pattern))}}}))
			want := c.want
			if want == nil {
				want = []fx{}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestPatternCredit: on a string that is neither a path nor a url, a pattern counts as a
// constraint only when Go can parse it (A5, user 2026-11-15: not credited). A HIGH keeps its
// severity reason; an INFO carries the pattern's (T4).
func TestPatternCredit(t *testing.T) {
	at := func(name string) string { return root + "/properties/" + name }
	cases := []struct {
		name, prop, pattern string
		want                []fx
	}{
		{"exec, does not parse", "cmd", `[`, []fx{{idU, "high", "exec-name", at("cmd"), usFix}}},
		{"exec, lookbehind", "cmd", `^(?<=a)b$`, []fx{{idU, "high", "exec-name", at("cmd"), usFix}}},
		{"exec, good pattern", "cmd", `^[a-z]{1,64}$`, nil},
		// Fix round 1 (R2): a parseable pattern over 4,096 instructions is fine for RE2 clients.
		{"exec, large but parseable", "command", `^[a-z0-9_-]{1,1000}( [a-z0-9_./=-]{1,1000}){0,1}( [a-z0-9_./=-]{1,1000}){0,1}$`, nil},
		{"cursor over the repeat limit", "cursor", `^[^\\x00-\\x20\\x7f]{0,4096}$`, []fx{{idU, "info", "repeat-limit", at("cursor"), usBadPatFx}}},
		{"plain, lookbehind", "note", `^(?<=a)b$`, []fx{{idU, "info", "pattern-unanalysable", at("note"), usBadPatFx}}},
		{"plain, idiom stripped", "note", `^/srv/(?!.*\\.\\.)[a-z]+$`, nil},
		{"plain, dot star stays credited", "note", `.*`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := withFix(t, checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", prop1(c.prop, c.pattern))}}}))
			want := c.want
			if want == nil {
				want = []fx{}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
		})
	}
	// T4: a destructive tool keeps its severity reason (fix round 2); since cli#99 that is MEDIUM
	// destructive-hint with its own fix line for a field that is not a note (TestDestructiveStrings
	// has the note field).
	d := `{"name":"t","annotations":{"destructiveHint":true},"inputSchema":` + closed(`"query":{"type":"string","pattern":"["}`) + `}`
	got := withFix(t, checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", d)}}}))
	if want := []fx{{idU, "medium", "destructive-hint", at("query"), usDestructiveFx}}; !slices.Equal(got, want) {
		t.Errorf("destructive: got %+v, want %+v", got, want)
	}
	// A broken pattern beside maxLength: the maxLength still constrains.
	if got := checkTools(t, tool(closed(`"cmd":{"type":"string","pattern":"[","maxLength":8}`))); len(got) != 0 {
		t.Fatalf("maxLength beside a broken pattern: %+v", got)
	}
}

// TestCreditBudget (T3): many distinct large patterns on non-path parameters spend only the
// credit counter. A path parameter after them keeps its own verdict (no check-budget), a broken
// exec pattern is still not credited, and a good pattern past the spent counter is not credited.
func TestCreditBudget(t *testing.T) {
	var tools []string
	seen := "^" + strings.Repeat("a", 1000) + "0_0$" // spend0's q0
	for i := range 44 {
		var props []string
		for j := range 50 {
			p := "^" + strings.Repeat("a", 1000) + fmt.Sprintf("%d_%d", i, j) + "$"
			props = append(props, fmt.Sprintf(`"q%d":{"type":"string","pattern":"%s"}`, j, p))
		}
		tools = append(tools, fmt.Sprintf(`{"name":"spend%d","inputSchema":%s}`, i, closed(strings.Join(props, ","))))
	}
	tools = append(tools, `{"name":"last","inputSchema":`+closed(`"path":{"type":"string","pattern":"^/srv/data/[a-z]+$"},`+
		`"cmd":{"type":"string","pattern":"["},"run_cmd":{"type":"string","pattern":"^[a-z]+$"},"note":{"type":"string","pattern":"^[a-z]+$"},`+
		// Fix round 2: a pattern credited before the counter ran out stays credited (class-free cache).
		`"again_cmd":{"type":"string","pattern":"`+seen+`"},"again_note":{"type":"string","pattern":"`+seen+`"}`)+`}`)
	fs := checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tools...)}}})
	last := "viewer/last#/inputSchema/properties/"
	got := map[string]fnd{}
	spent := 0
	for _, f := range fs {
		if strings.HasPrefix(f.Location.Pointer, last) {
			got[strings.TrimPrefix(f.Location.Pointer, last)] = fnd{f.ID, f.Severity.String(), f.Detail, ""}
			if f.Detail == detailCheckBudget && f.Fix != usBudgetFx {
				t.Errorf("check-budget fix = %q", f.Fix)
			}
		} else if f.Detail == detailCheckBudget {
			spent++
		}
		if f.ID == idNA || f.ID == idP {
			t.Errorf("path or not-analyzable finding: %+v", f)
		}
	}
	want := map[string]fnd{
		"cmd":     {idU, "high", "exec-name", ""},
		"run_cmd": {idU, "high", "exec-name", ""},
		"note":    {idU, "info", "check-budget", ""},
	}
	if len(got) != len(want) {
		t.Errorf("last tool: %+v", got)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %+v, want %+v", k, got[k], w)
		}
	}
	if spent == 0 {
		t.Error("the credit counter was never spent")
	}
}

// TestPatternPropertiesValueBound characterises a real-server report (no rule change): a patternProperties
// value with maxLength is constrained; one without is an INFO unconstrained-string at its pointer.
func TestPatternPropertiesValueBound(t *testing.T) {
	ptr := root + "/patternProperties/^x$"
	got := checkTools(t, tool(`{"type":"object","patternProperties":{"^x$":{"type":"string","maxLength":10}}}`))
	if slices.ContainsFunc(got, func(f fnd) bool { return f.ID == idU && f.Pointer == ptr }) {
		t.Errorf("(a) bounded value: %+v", got)
	}
	got = checkTools(t, tool(`{"type":"object","additionalProperties":false,"patternProperties":{"^x$":{"type":"string"}}}`))
	if !slices.Contains(got, g(idU, "info", "", "/patternProperties/^x$")) {
		t.Errorf("(b) free value: %+v", got)
	}
}

// The fix lines of cli#99, verbatim from the rule pack.
const (
	usDestructiveFx = `This tool is marked destructive and this value shapes what it does: constrain it with an enum, pattern or maxLength, or suppress it if the server only stores it`
	usNoteFx        = `Free text on a destructive tool; usually safe to leave, add maxLength if the server stores it`
	urlFix          = `If the server fetches this URL, pin the scheme and host with a pattern or an enum; if it only stores or shows it, suppress it here`
)

// destructiveTool is a tool t marked destructiveHint: true with the given inputSchema.
func destructiveTool(schema string) string {
	return `{"name":"t","annotations":{"destructiveHint":true},"inputSchema":` + schema + `}`
}

// TestDestructiveStrings (cli#99, Addendum B): on a destructive tool an unconstrained string is
// HIGH only for an exec-like name; a free-text note field (last token in params.note, no earlier
// exec, path or url token) is INFO note-field; any other string is MEDIUM destructive-hint.
func TestDestructiveStrings(t *testing.T) {
	at := func(name string) string { return root + "/properties/" + name }
	note := func(name string) []fx { return []fx{{idU, "info", "note-field", at(name), usNoteFx}} }
	medium := func(name string) []fx { return []fx{{idU, "medium", "destructive-hint", at(name), usDestructiveFx}} }
	exec := func(name string) []fx { return []fx{{idU, "high", "exec-name", at(name), usFix}} }
	free := `{"type":"string"}`
	for _, c := range []struct {
		name, prop, schema string
		destructive        bool
		want               []fx
	}{
		{"reason", "reason", free, true, note("reason")},
		{"plural messages", "messages", free, true, note("messages")},
		{"commit_message", "commit_message", free, true, note("commit_message")},
		{"Description", "Description", free, true, note("Description")},
		{"note with an uncredited pattern", "reason", `{"type":"string","pattern":"["}`, true,
			[]fx{{idU, "info", "pattern-unanalysable", at("reason"), usBadPatFx}}},
		{"query", "query", free, true, medium("query")},
		{"messageId", "messageId", free, true, medium("messageId")},
		{"subject", "subject", free, true, medium("subject")},
		{"sql_description: exec token before the note", "sql_description", free, true, medium("sql_description")},
		{"file_title: path token before the note", "file_title", free, true, medium("file_title")},
		{"url_label: url token before the note", "url_label", free, true, medium("url_label")},
		// fix round 1: an earlier token is read with its plural s stripped, as the last one is.
		{"commands_summary", "commands_summary", free, true, medium("commands_summary")},
		{"commandsSummary", "commandsSummary", free, true, medium("commandsSummary")},
		{"files_title", "files_title", free, true, medium("files_title")},
		{"urls_label", "urls_label", free, true, medium("urls_label")},
		{"cmd", "cmd", free, true, exec("cmd")},
		{"sql", "sql", free, true, exec("sql")},
		{"script", "script", free, true, exec("script")},
		{"jsonPath", "jsonPath", free, true, medium("jsonPath")},
		{"medium with an uncredited pattern keeps its reason", "query", `{"type":"string","pattern":"["}`, true, medium("query")},
		{"constrained", "query", `{"type":"string","maxLength":64}`, true, nil},
		{"non-destructive reason", "reason", free, false, []fx{{idU, "info", "", at("reason"), usFix}}},
		{"non-destructive query", "query", free, false, []fx{{idU, "info", "", at("query"), usFix}}},
		{"url on a destructive tool: one finding", "url", free, true, []fx{{idL, "medium", "no-pattern", at("url"), urlFix}}},
		{"path on a destructive tool stays HIGH", "path", free, true, []fx{{idP, "high", "no-pattern", at("path"), corePack(t)[idP].Fix}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := closed(`"` + c.prop + `":` + c.schema)
			tl := tool(s)
			if c.destructive {
				tl = destructiveTool(s)
			}
			got := withFix(t, checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tl)}}}))
			want := c.want
			if want == nil {
				want = []fx{}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestEveryNoteToken (fix round 1): each token of the pack's note list, alone, is a note field on
// a destructive tool.
func TestEveryNoteToken(t *testing.T) {
	notes := corePack(t)[idU].Params["note"]
	if len(notes) == 0 {
		t.Fatal("the pack has no note tokens")
	}
	for _, n := range notes {
		got := withFix(t, checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default",
			destructiveTool(closed(`"`+n+`":{"type":"string"}`)))}}}))
		if want := []fx{{idU, "info", "note-field", root + "/properties/" + n, usNoteFx}}; !slices.Equal(got, want) {
			t.Errorf("%s: got %+v, want %+v", n, got, want)
		}
	}
}

// TestNoteNestedLimit pins a recorded v0.1 limit (fix round 1): only a property's own name is
// read, never its parents', so a description under a command object on a destructive tool is
// an INFO note field.
func TestNoteNestedLimit(t *testing.T) {
	s := closed(`"command":{"type":"object","additionalProperties":false,"properties":{"description":{"type":"string"}}}`)
	got := checkTools(t, destructiveTool(s))
	if want := []fnd{g(idU, "info", "note-field", "/properties/command/properties/description")}; !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// TestDestructiveCap (fix round 1): past the per-tool cap, findings-capped carries the highest
// severity dropped: MEDIUM for a dropped non-note field, HIGH for a dropped exec name.
func TestDestructiveCap(t *testing.T) {
	var notes []string
	for i := 0; i < maxPerTool; i++ {
		notes = append(notes, fmt.Sprintf(`"note_%02d":{"type":"string"}`, i))
	}
	for _, c := range []struct{ last, sev string }{{"z_query", "medium"}, {"z_cmd", "high"}} {
		t.Run(c.last, func(t *testing.T) {
			props := append(slices.Clone(notes), `"`+c.last+`":{"type":"string"}`)
			got := checkTools(t, destructiveTool(closed(strings.Join(props, ","))))
			if len(got) != maxPerTool+1 || got[0] != g(idU, c.sev, "findings-capped", "") {
				t.Fatalf("%d findings, first %+v", len(got), got[0])
			}
			for _, f := range got[1:] {
				if f.Sev != "info" || f.Detail != "note-field" {
					t.Fatalf("kept %+v", f)
				}
			}
		})
	}
}

// TestURLMedium (cli#99): every url-unbounded finding is MEDIUM (the surface cannot tell a
// fetched URL from a stored one); path-unbounded stays HIGH; not-analyzable on a url stays HIGH.
func TestURLMedium(t *testing.T) {
	at := func(name string) string { return root + "/properties/" + name }
	for _, c := range []struct {
		name, prop, schema string
		want               fnd
	}{
		{"url no pattern", "url", `{"type":"string"}`, fnd{idL, "medium", "no-pattern", at("url")}},
		{"url format only", "url", `{"type":"string","format":"uri"}`, fnd{idL, "medium", "no-pattern", at("url")}},
		{"webhook optional scheme", "webhook", `{"type":"string","pattern":"^https?://"}`, fnd{idL, "medium", "no-host", at("webhook")}},
		{"url unanalysable stays HIGH", "url", `{"type":"string","pattern":"^(?i)https://a\\.com/"}`, fnd{idNA, "high", "pattern-unanalysable", at("url")}},
		{"path dotdot stays HIGH", "path", `{"type":"string","pattern":"^/srv/data/.*"}`, fnd{idP, "high", "pattern-admits-dotdot", at("path")}},
		{"path no prefix stays HIGH", "path", `{"type":"string","pattern":"[a-z]+"}`, fnd{idP, "high", "no-prefix", at("path")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := checkTools(t, tool(closed(`"`+c.prop+`":`+c.schema)))
			if want := []fnd{c.want}; !slices.Equal(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestRankMedium (cli#99): at one pointer a MEDIUM widened beats url-unbounded (now MEDIUM) and a
// MEDIUM unconstrained-string; url-unbounded beats a MEDIUM or INFO unconstrained-string;
// path-unbounded still beats a HIGH unconstrained-string.
func TestRankMedium(t *testing.T) {
	p := corePack(t)
	at := func(id string, sev rules.Severity) report.Finding {
		f := report.FromRule(p[id], report.Loc(1, "r"), "t")
		f.Severity = sev
		return f
	}
	for _, c := range []struct {
		name string
		in   []report.Finding
		want string
		sev  rules.Severity
	}{
		{"widened medium beats url", []report.Finding{at(idL, rules.Medium), at(idW, rules.Medium)}, idW, rules.Medium},
		{"widened medium beats destructive medium", []report.Finding{at(idU, rules.Medium), at(idW, rules.Medium)}, idW, rules.Medium},
		{"url beats destructive medium", []report.Finding{at(idU, rules.Medium), at(idL, rules.Medium)}, idL, rules.Medium},
		{"url beats info", []report.Finding{at(idU, rules.Info), at(idL, rules.Medium)}, idL, rules.Medium},
		{"high unconstrained beats url", []report.Finding{at(idL, rules.Medium), at(idU, rules.High)}, idU, rules.High},
		{"high unconstrained beats widened medium", []report.Finding{at(idW, rules.Medium), at(idU, rules.High)}, idU, rules.High},
		{"path beats high unconstrained", []report.Finding{at(idU, rules.High), at(idP, rules.High)}, idP, rules.High},
		{"destructive medium beats additional", []report.Finding{at(idA, rules.Info), at(idU, rules.Medium)}, idU, rules.Medium},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := resolve(c.in)
			if len(out) != 1 || out[0].ID != c.want || out[0].Severity != c.sev {
				t.Fatalf("got %+v, want one %s %s", out, c.want, c.sev)
			}
		})
	}
}
