package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

var update = flag.Bool("update", false, "rewrite testdata/doc/*.json")

// tok is a GitHub token built at run time, so no secret sits in the source.
var tok = "gh" + "p_" + strings.Repeat("a1B2", 9)

var docNow = time.Date(2026, 11, 20, 10, 11, 12, 0, time.UTC)

func base() DocInput {
	return DocInput{Version: "0.1.0", Now: docNow, Method: "test", Gate: lock.GateResult{Status: lock.StatusMatch},
		RulesRan: true, FailOn: rules.High}
}

func docCases() map[string]DocInput {
	c := map[string]DocInput{}
	c["match-no-findings"] = base()

	in := base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged, Reasons: []string{`tool-added viewer "run_shell"`}}
	in.Changes = []lock.Change{{Kind: "tool-added", Role: "viewer", View: "default", Key: "run_shell", LockLine: 11}}
	in.Failing, in.Exit = []int{0}, 1
	c["changed-tool-added"] = in

	in = base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged}
	in.Changes = []lock.Change{
		{Kind: "tool-changed", Role: "viewer", View: "default", Key: "a", Fields: []string{"description"}, LockLine: 5},
		{Kind: "tool-added", Role: "viewer", View: "default", Key: "b", LockLine: 9},
		{Kind: "roles-reordered", LockLine: 2},
	}
	in.Failing, in.Exit = []int{1}, 1
	c["cosmetic-beside-added"] = in

	// cli#126: a whitespace-only change that fails carries whitespaceOnly; a real change and a
	// whitespace-only change set aside (not failing) do not.
	in = base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged}
	ws, real, aside := wsChg("viewer", "a", false), wsChg("viewer", "b", true), wsChg("ops", "c", false)
	ws.LockLine, real.LockLine, aside.LockLine = 5, 9, 14
	in.Changes = []lock.Change{ws, real, aside}
	in.Failing, in.Exit = []int{0, 1}, 1
	c["whitespace-only"] = in

	in = base()
	det := f("MCP02.schema.unconstrained-string", rules.Info, 0, "viewer/t#/inputSchema/properties/q", "t")
	det.Detail = "exec-name"
	sup := f("MCP02.schema.path-unbounded", rules.High, 14, "viewer/read#/inputSchema/properties/path", "read")
	sup.Suppressed = true
	in.Findings = []Finding{
		withOWASP(f("MCP03.poison.hidden-unicode", rules.Critical, 7, "viewer/a#/description", "a"), "MCP03:2025"),
		withOWASP(f("MCP02.schema.url-unbounded", rules.High, 8, "viewer/b#/inputSchema/properties/u", "b"), "MCP02:2025"),
		f(pd, rules.Medium, 9, "viewer/search_tools", "search_tools"),
		withOWASP(f("MCP03.poison.sensitive-path", rules.Low, 10, "viewer/c#/description", "c"), "MCP03:2025"),
		withOWASP(det, "MCP02:2025"),
		withOWASP(sup, "MCP02:2025"),
	}
	in.Exit = 1
	c["findings-mixed"] = in

	in = base()
	in.RulesRan, in.RulesReason = false, "rules: not run (CI without --base)"
	c["rules-not-run"] = in

	in = base()
	in.RolesSkipped = true
	c["roles-skipped"] = in

	in = base()
	in.Gate = lock.GateResult{Status: lock.StatusWriteFirst, Reasons: []string{"no fastassert.lock yet; run fastassert lock --update"}}
	in.Wrote = true
	in.Changes = []lock.Change{{Kind: "role-added", Role: "viewer"}}
	in.Findings = []Finding{f(pd, rules.Medium, 0, "viewer/search_tools", "search_tools")}
	c["write-first"] = in

	loose := []config.Change{{Key: "suppressions", Item: "MCP02.schema.path-unbounded viewer/read", Old: "", New: "2027-01-31", Loosens: true}}
	in = base()
	in.Loosened, in.Strict, in.FailOn, in.Exit = loose, true, rules.Critical, 1
	c["config-loosened-strict"] = in
	in = base()
	in.Loosened = loose
	c["config-loosened-default"] = in

	in = base()
	in.Gate = lock.GateResult{Exit: 2, Status: lock.StatusUnreadable, Reasons: []string{"fastassert.lock is unreadable; rerun the tests and fastassert lock --update"}}
	in.Changes = []lock.Change{{Kind: "tool-added", Role: "viewer", View: "default", Key: "x"}}
	in.Failing, in.Exit = []int{0}, 2
	in.Findings = []Finding{f(pd, rules.Medium, 0, "viewer/x", "x")}
	in.Loosened = loose
	c["gate-unreadable"] = in

	// cli#117: a cap, off, and params only on a rule with no finding (SARIF must still describe it).
	in = base()
	capped := withOWASP(f("MCP02.schema.path-unbounded", rules.Medium, 22, "viewer/health_check#/inputSchema/properties/health_check_path", "health_check"), "MCP02:2025")
	capped.Overridden = true
	in.Findings = []Finding{capped}
	in.Overrides = ovCases()
	in.Pack = rules.Pack{}
	for _, id := range []string{"MCP02.schema.path-unbounded", "MCP02.schema.url-unbounded", "MCP02.roles.destructive-visible-low"} {
		in.Pack[id] = rules.Rule{ID: id, Message: "msg " + id, Fix: "fix " + id, OWASP: "MCP02:2025"}
	}
	c["overrides"] = in
	return c
}

func ovCases() []config.Override {
	return []config.Override{
		{Rule: "MCP02.schema.path-unbounded", Severity: "medium", Reason: "health checks take a route " + tok},
		{Rule: "MCP02.schema.url-unbounded", Severity: "off", Reason: "fetch is sandboxed"},
		{Rule: "MCP02.roles.destructive-visible-low", Params: map[string]config.ParamEdit{"names": {Add: []string{"archive"}}}, Reason: "archive deletes"},
	}
}

// TestDocOverridesOnlyWhenRulesRan (cli#117): a run whose rules did not run, or that the gate
// refused, lists no overrides.
func TestDocOverridesOnlyWhenRulesRan(t *testing.T) {
	for name, in := range map[string]DocInput{"not run": docCases()["rules-not-run"], "refused": docCases()["gate-unreadable"]} {
		in.Overrides = ovCases()
		if out, _ := render(t, in); bytes.Contains(out, []byte("overrides")) {
			t.Errorf("%s: %s", name, out)
		}
	}
}

func withOWASP(f Finding, o string) Finding { f.OWASP = o; return f }

func render(t *testing.T, in DocInput) ([]byte, map[string]any) {
	t.Helper()
	var b bytes.Buffer
	if err := WriteJSON(&b, NewDoc(in)); err != nil {
		t.Fatal(err)
	}
	out := b.Bytes()
	if bytes.Count(out, []byte("\n")) != 1 || out[len(out)-1] != '\n' {
		t.Fatalf("not one line: %q", out)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("does not decode: %v\n%s", err, out)
	}
	return out, m
}

func TestDocGolden(t *testing.T) {
	for name, in := range docCases() {
		t.Run(name, func(t *testing.T) {
			out, _ := render(t, in)
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, out, "", "  "); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", "doc", name+".json")
			if *update {
				if err := os.WriteFile(path, pretty.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path) //nolint:gosec // G304: fixed golden path under testdata
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pretty.Bytes(), want) {
				t.Errorf("%s differs; rerun with -update and review the diff\ngot:\n%s", path, pretty.Bytes())
			}
		})
	}
}

// field walks m by keys and array indexes.
func field(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			v = v.(map[string]any)[k]
		case int:
			v = v.([]any)[k]
		}
	}
	return v
}

// strs collects every string in v.
func strs(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			strs(e, out)
		}
	case map[string]any:
		for k, e := range x {
			*out = append(*out, k)
			strs(e, out)
		}
	}
}

// A token in any identity string (a pointer, after a pointer or percent escape too; a change's
// role, view and key; an evidence rule and kind from the lockfile; a reason; a config value)
// never reaches the document (F1, A3).
func TestDocRedactsIdentity(t *testing.T) {
	in := base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged, Reasons: []string{`tool-removed viewer "old_` + tok + `"`}}
	in.Changes = []lock.Change{
		{Kind: "tool-removed", Role: "viewer", View: "default", Key: "old_" + tok},
		{Kind: "tool-added", Role: tok, View: tok, Key: "x"},
		{Kind: "evidence-removed", Role: "viewer", View: "default", Key: "t", Old: surface.Evidence{RuleID: "x." + tok, Kind: "k-" + tok, Key: "t"}},
	}
	in.Findings = []Finding{
		f(pd, rules.Medium, 1, "viewer/t#/inputSchema/properties/~1"+tok, "t"),
		f(pd, rules.Medium, 2, "viewer/t#/inputSchema/properties/%2F"+tok, "t"),
		f(pd, rules.Medium, 3, "viewer/"+tok, tok),
	}
	in.Loosened = []config.Change{{Key: "ignoreTools", Item: tok, New: tok, Loosens: true}}
	in.Exit = 1
	_, m := render(t, in)
	var all []string
	strs(m, &all)
	for _, s := range all {
		if strings.Contains(s, tok) {
			t.Errorf("the document holds the token in %q", s)
		}
	}
}

// Hostile text stays data: the decoded document holds exactly the redacted input, and the bytes
// hold no raw "##[" (A13).
func TestDocHostile(t *testing.T) {
	hostile := []string{"[x](http://evil)", "##[group]x", "\x1b[31mred", "a\u202eb", "t\U000E0041g", "<script>&", "bad\xffutf8", "../../etc/passwd"}
	for _, h := range hostile {
		in := base()
		in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged, Reasons: []string{"reason " + h}}
		in.Changes = []lock.Change{{Kind: "tool-added", Role: "viewer", View: "default", Key: h}}
		in.Findings = []Finding{f(pd, rules.Medium, 1, "viewer/"+h, h)}
		in.Exit = 1
		out, m := render(t, in)
		if bytes.Contains(out, []byte("##[")) {
			t.Errorf("%q: raw ##[ in %s", h, out)
		}
		want := strings.ToValidUTF8(h, "\uFFFD")
		if got := field(t, m, "surface", "changes", 0, "key"); got != want {
			t.Errorf("%q: key decodes to %q", h, got)
		}
		if got := field(t, m, "findings", 0, "location", "pointer"); got != "viewer/"+want {
			t.Errorf("%q: pointer decodes to %q", h, got)
		}
		if got := field(t, m, "surface", "reasons", 0); got != "reason "+want {
			t.Errorf("%q: reason decodes to %q", h, got)
		}
	}
}

func TestDocEmptyArrays(t *testing.T) {
	_, m := render(t, base())
	for _, p := range [][]any{{"findings"}, {"surface", "changes"}, {"surface", "reasons"}, {"rules", "skipped"}} {
		if v, ok := field(t, m, p...).([]any); !ok || len(v) != 0 {
			t.Errorf("%v = %#v, want []", p, field(t, m, p...))
		}
	}
}

// A verdict that exits 2 or more reports its status, reasons and exit only (A4, A14).
func TestDocRefusedRunHasNoResults(t *testing.T) {
	_, m := render(t, docCases()["gate-unreadable"])
	if n := len(field(t, m, "surface", "changes").([]any)); n != 0 {
		t.Errorf("changes = %d", n)
	}
	if n := len(field(t, m, "findings").([]any)); n != 0 {
		t.Errorf("findings = %d", n)
	}
	if field(t, m, "rules", "ran") != false || field(t, m, "rules", "reason") != "not reported: the gate refused the run (unreadable)" {
		t.Errorf("rules = %v", field(t, m, "rules"))
	}
	if field(t, m, "summary", "exit") != 2.0 || field(t, m, "surface", "status") != "unreadable" {
		t.Errorf("summary = %v", field(t, m, "summary"))
	}
}

// After a write-first, the reasons telling the user to run lock --update are left out, as in text.
func TestDocWroteDropsUpdateReason(t *testing.T) {
	_, m := render(t, docCases()["write-first"])
	if n := len(field(t, m, "surface", "reasons").([]any)); n != 0 {
		t.Errorf("reasons = %v", field(t, m, "surface", "reasons"))
	}
}

// A loosening counts as failing only in strict mode, whatever failOn says (D8, A5).
func TestDocLoosening(t *testing.T) {
	for name, wantFailing := range map[string]float64{"config-loosened-strict": 1, "config-loosened-default": 0} {
		_, m := render(t, docCases()[name])
		if got := field(t, m, "summary", "failing"); got != wantFailing {
			t.Errorf("%s: failing = %v, want %v", name, got, wantFailing)
		}
		if field(t, m, "summary", "high") != 1.0 {
			t.Errorf("%s: high = %v", name, field(t, m, "summary", "high"))
		}
		fd := field(t, m, "findings", 0)
		if field(t, fd, "id") != "GATE.config-loosened" || field(t, fd, "owasp") != nil ||
			field(t, fd, "location", "file") != "fastassert.yaml" || field(t, fd, "location", "line") != nil {
			t.Errorf("%s: finding = %v", name, fd)
		}
	}
}

// owasp is null for SURFACE.* and GATE.* and when a rule has none; line is null when 0.
func TestDocNulls(t *testing.T) {
	_, m := render(t, docCases()["findings-mixed"])
	for _, v := range field(t, m, "findings").([]any) {
		id := field(t, v, "id").(string)
		o := field(t, v, "owasp")
		if strings.HasPrefix(id, "SURFACE.") && o != nil || !strings.HasPrefix(id, "SURFACE.") && o == nil {
			t.Errorf("%s: owasp = %v", id, o)
		}
		if l := field(t, v, "location", "line"); l != nil && l.(float64) < 1 {
			t.Errorf("%s: line = %v", id, l)
		}
	}
}

// The summary counts every finding, as text does, through one tally.
func TestDocSummaryMatchesText(t *testing.T) {
	in := docCases()["findings-mixed"]
	_, m := render(t, in)
	var text bytes.Buffer
	WriteText(&text, in.Findings, in.FailOn, true)
	s := field(t, m, "summary").(map[string]any)
	want := "findings: 6 (critical 1, high 2, medium 1, low 1, info 1), 1 suppressed, 2 at or above high"
	if !strings.Contains(text.String(), want) {
		t.Fatalf("text summary changed: %s", text.String())
	}
	for k, v := range map[string]float64{"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 1, "suppressed": 1, "failing": 2, "exit": 1} {
		if s[k] != v {
			t.Errorf("summary.%s = %v, want %v", k, s[k], v)
		}
	}
}

// NewDoc marks failing changes in linear time: a membership scan per change was quadratic (about
// 4.6 s at 200k changes, about 115 s at 1M). Linear takes 0.46 s at 1M, about 2 s under -race;
// the 60 s bound leaves room for CI load and still separates the two (cli#80). Skipped under -short.
func TestNewDocLinearFailing(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 1,000,000 changes")
	}
	const n = 1_000_000
	in := base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged}
	in.Changes = make([]lock.Change, n)
	in.Failing = make([]int, n)
	for i := range in.Changes {
		in.Changes[i] = lock.Change{Kind: "tool-added", Role: "viewer", View: "default", Key: "t"}
		in.Failing[i] = i
	}
	in.Exit = 1
	done := make(chan Doc, 1)
	start := time.Now()
	go func() { done <- NewDoc(in) }()
	select {
	case d := <-done:
		t.Logf("NewDoc with %d failing changes: %v", n, time.Since(start))
		if len(d.Surface.Changes) != n {
			t.Fatalf("changes = %d, want %d", len(d.Surface.Changes), n)
		}
		for i, c := range d.Surface.Changes {
			if !c.Fails {
				t.Fatalf("change %d does not fail", i)
			}
		}
	case <-time.After(60 * time.Second):
		t.Fatalf("NewDoc with %d failing changes took over 60 s", n)
	}
}

// One filter drops the "run fastassert lock --update" reasons after a write, for text and the
// document alike (cli#80): only the suffix counts.
func TestDropUpdateHint(t *testing.T) {
	hint := "no fastassert.lock yet; run fastassert lock --update"
	middle := "run fastassert lock --update and commit fastassert.lock"
	other := `view "extra" of role "viewer" is in the base fastassert.lock and was removed`
	for _, c := range []struct {
		name  string
		in    []string
		wrote bool
		want  []string
	}{
		{"wrote drops the hint", []string{hint, other}, true, []string{other}},
		{"not wrote keeps it", []string{hint, other}, false, []string{hint, other}},
		{"phrase in the middle is kept", []string{middle}, true, []string{middle}},
		{"empty", []string{}, true, []string{}},
		{"nil", nil, false, []string{}},
	} {
		got := DropUpdateHint(c.in, c.wrote)
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") || len(got) != len(c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// TestDocOverrideWordsRedacted: override words go through secrets.Redact in JSON and SARIF.
func TestDocOverrideWordsRedacted(t *testing.T) {
	in := docCases()["overrides"]
	in.Overrides = append(slices.Clone(in.Overrides), config.Override{Rule: "MCP03.poison.sensitive-path",
		Params: map[string]config.ParamEdit{"paths": {Add: []string{"/" + tok}, Remove: []string{tok}}}, Reason: "r"})
	out, _ := render(t, in)
	var s bytes.Buffer
	if err := WriteSARIF(&s, NewDoc(in)); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"json": out, "sarif": s.Bytes()} {
		if bytes.Contains(b, []byte(tok)) {
			t.Errorf("%s carries the token: %s", name, b)
		}
	}
}
