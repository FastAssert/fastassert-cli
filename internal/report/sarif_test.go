package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The SARIF shape the tests accept: decoded with DisallowUnknownFields, so any field the
// renderer adds must be added here on purpose (D19).
type sLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []sRun `json:"runs"`
}

type sRun struct {
	Tool struct {
		Driver struct {
			Name    string  `json:"name"`
			Version string  `json:"version"`
			Rules   []sRule `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results     []sResult `json:"results"`
	Invocations []struct {
		ExecutionSuccessful        bool `json:"executionSuccessful"`
		ExitCode                   int  `json:"exitCode"`
		RuleConfigurationOverrides []struct {
			Descriptor struct {
				ID string `json:"id"`
			} `json:"descriptor"`
			Configuration struct {
				Enabled    *bool  `json:"enabled"`
				Level      string `json:"level"`
				Parameters map[string]struct {
					Add    []string `json:"add"`
					Remove []string `json:"remove"`
				} `json:"parameters"`
			} `json:"configuration"`
			Properties struct {
				Reason   string `json:"reason"`
				Severity string `json:"severity"`
			} `json:"properties"`
		} `json:"ruleConfigurationOverrides"`
	} `json:"invocations"`
	Properties struct {
		RulesRan bool `json:"rulesRan"`
	} `json:"properties"`
}

type sText struct {
	Text string `json:"text"`
}

type sRule struct {
	ID               string `json:"id"`
	ShortDescription sText  `json:"shortDescription"`
	Help             *sText `json:"help"`
	Properties       *struct {
		OWASP string `json:"owasp"`
	} `json:"properties"`
}

type sResult struct {
	RuleID    string `json:"ruleId"`
	Level     string `json:"level"`
	Message   sText  `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region *struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
		LogicalLocations []struct {
			FullyQualifiedName string `json:"fullyQualifiedName"`
		} `json:"logicalLocations"`
	} `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Suppressions        []struct {
		Kind string `json:"kind"`
	} `json:"suppressions"`
	Properties *struct {
		Severity string `json:"severity"`
		OWASP    string `json:"owasp"`
	} `json:"properties"`
}

func (r sResult) fqn() string { return r.Locations[0].LogicalLocations[0].FullyQualifiedName }

func renderSARIF(t *testing.T, in DocInput) ([]byte, sLog) {
	t.Helper()
	var b bytes.Buffer
	if err := WriteSARIF(&b, NewDoc(in)); err != nil {
		t.Fatal(err)
	}
	out := b.Bytes()
	if bytes.Count(out, []byte{'\n'}) != 1 || out[len(out)-1] != '\n' {
		t.Fatalf("not one line: %q", out)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	var l sLog
	if err := dec.Decode(&l); err != nil {
		t.Fatalf("does not strictly decode: %v\n%s", err, out)
	}
	if len(l.Runs) != 1 {
		t.Fatalf("runs = %d", len(l.Runs))
	}
	return out, l
}

func TestSARIFGolden(t *testing.T) {
	cases := docCases()
	for _, name := range []string{"findings-mixed", "changed-tool-added", "write-first", "whitespace-only", "overrides"} {
		t.Run(name, func(t *testing.T) {
			out, _ := renderSARIF(t, cases[name])
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, out, "", "  "); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", "sarif", name+".sarif")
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

// keys collects every object key in v.
func keys(v any, out *[]string) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			keys(e, out)
		}
	case map[string]any:
		for k, e := range x {
			*out = append(*out, k)
			keys(e, out)
		}
	}
}

func TestSARIFStructure(t *testing.T) {
	for name, in := range docCases() {
		t.Run(name, func(t *testing.T) {
			out, l := renderSARIF(t, in)
			if l.Version != "2.1.0" || l.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
				t.Errorf("version %q schema %q", l.Version, l.Schema)
			}
			run := l.Runs[0]
			if run.Tool.Driver.Name != "fastassert" || run.Tool.Driver.Version != "0.1.0" {
				t.Errorf("driver = %+v", run.Tool.Driver)
			}
			if run.Results == nil {
				t.Error("results is null, want []")
			}
			var ids []string
			for _, r := range run.Tool.Driver.Rules {
				ids = append(ids, r.ID)
			}
			if !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
				t.Errorf("driver.rules not sorted and unique: %v", ids)
			}
			used := map[string]bool{}
			for _, r := range run.Results {
				used[r.RuleID] = true
				if r.RuleID == "" || r.Message.Text == "" || !slices.Contains([]string{"error", "warning", "note"}, r.Level) {
					t.Errorf("result %+v", r)
				}
				if !slices.Contains(ids, r.RuleID) {
					t.Errorf("%s not in driver.rules", r.RuleID)
				}
				if len(r.Locations) != 1 || len(r.Locations[0].LogicalLocations) != 1 || r.fqn() == "" {
					t.Fatalf("%s: locations %+v", r.RuleID, r.Locations)
				}
				if reg := r.Locations[0].PhysicalLocation.Region; reg != nil && reg.StartLine < 1 {
					t.Errorf("%s: startLine %d", r.RuleID, reg.StartLine)
				}
				if h := r.PartialFingerprints["primaryLocationLineHash"]; len(h) != 64 || len(r.PartialFingerprints) != 1 {
					t.Errorf("%s: fingerprints %v", r.RuleID, r.PartialFingerprints)
				}
			}
			// An overridden rule is listed even with no result, so each descriptor resolves (cli#117).
			for _, o := range run.Invocations[0].RuleConfigurationOverrides {
				used[o.Descriptor.ID] = true
				if !slices.Contains(ids, o.Descriptor.ID) {
					t.Errorf("override descriptor %s not in driver.rules", o.Descriptor.ID)
				}
			}
			for _, id := range ids {
				if !used[id] {
					t.Errorf("driver.rules lists %s, which has no result and no override", id)
				}
			}
			var m any
			if err := json.Unmarshal(out, &m); err != nil {
				t.Fatal(err)
			}
			var ks []string
			keys(m, &ks)
			for _, k := range ks {
				if k == "snippet" || k == "contextRegion" {
					t.Errorf("key %q present", k)
				}
			}
		})
	}
	// A verdict that exits 2 or more has no results (A4).
	if _, l := renderSARIF(t, docCases()["gate-unreadable"]); len(l.Runs[0].Results) != 0 {
		t.Errorf("gate-unreadable results = %d", len(l.Runs[0].Results))
	}
}

func levels(l sLog) map[string]string {
	m := map[string]string{}
	for _, r := range l.Runs[0].Results {
		m[r.fqn()] = r.Level
	}
	return m
}

func TestSARIFLevels(t *testing.T) {
	in := base()
	for i, s := range []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low, rules.Info} {
		in.Findings = append(in.Findings, f(pd, s, i+1, "viewer/"+s.String(), s.String()))
	}
	_, l := renderSARIF(t, in)
	for _, r := range l.Runs[0].Results {
		want := map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}[r.Properties.Severity]
		if r.Level != want {
			t.Errorf("%s: level %s, want %s", r.Properties.Severity, r.Level, want)
		}
	}
	if len(l.Runs[0].Results) != 5 {
		t.Fatalf("results = %d", len(l.Runs[0].Results))
	}

	// Only the change that fails the gate is an error (D9).
	_, l = renderSARIF(t, docCases()["cosmetic-beside-added"])
	if got := levels(l); got["viewer/a"] != "note" || got["viewer/b"] != "error" || got["#/roles"] != "note" {
		t.Errorf("change levels = %v", got)
	}

	// A loosening is an error only in strict mode (A5), whatever failOn says.
	for name, want := range map[string]string{"config-loosened-strict": "error", "config-loosened-default": "note"} {
		_, l := renderSARIF(t, docCases()[name])
		r := l.Runs[0].Results[0]
		if r.RuleID != Loosened || r.Level != want || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != config.FileName ||
			r.Locations[0].PhysicalLocation.Region != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// Server text never reaches message.text, which GitHub renders; it sits only in the logical
// location's name (D10).
func TestSARIFMessageIsStatic(t *testing.T) {
	in := base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged}
	in.Changes = []lock.Change{{Kind: "tool-added", Role: "viewer", View: "default", Key: "[x](http://evil)"}}
	in.Failing, in.Exit = []int{0}, 1
	in.Findings = []Finding{f(pd, rules.Medium, 3, "viewer/t#/inputSchema/properties/[x](http:%2F%2Fevil)", "t")}
	_, l := renderSARIF(t, in)
	if len(l.Runs[0].Results) != 2 {
		t.Fatalf("results = %d", len(l.Runs[0].Results))
	}
	for _, r := range l.Runs[0].Results {
		if strings.Contains(r.Message.Text, "evil") {
			t.Errorf("message holds server text: %q", r.Message.Text)
		}
		if !strings.Contains(r.fqn(), "[x](http:") {
			t.Errorf("fullyQualifiedName = %q", r.fqn())
		}
	}
	if got := l.Runs[0].Results[0].Message.Text; got != "surface change: tool-added" {
		t.Errorf("change message = %q", got)
	}
}

// Each change gets a distinct name (A6).
func TestSARIFChangeNames(t *testing.T) {
	ev := func(kind string) surface.Evidence {
		return surface.Evidence{RuleID: "MCP02.schema.widened", Kind: kind, Key: "t", Digest: "sha256:00"}
	}
	in := base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged}
	in.Changes = []lock.Change{
		{Kind: "method-changed", LockLine: 1},
		{Kind: "server-changed", LockLine: 2},
		{Kind: "roles-reordered", LockLine: 3},
		{Kind: "role-added", Role: "admin", LockLine: 3},
		{Kind: "role-removed", Role: "ops", LockLine: 4},
		{Kind: "tool-added", Role: "viewer", View: "default", Key: "x"},
		{Kind: "prompt-removed", Role: "viewer", View: "beta", Key: "p"},
		{Kind: "evidence-added", Role: "viewer", View: "default", Key: "t", New: ev("a")},
		{Kind: "evidence-removed", Role: "viewer", View: "beta", Key: "t", Old: ev("b")},
	}
	in.Failing, in.Exit = []int{5}, 1 // a failing change carries the exit, so no GATE.verdict (cli#80)
	_, l := renderSARIF(t, in)
	var got []string
	for _, r := range l.Runs[0].Results {
		got = append(got, r.fqn())
	}
	want := []string{"#/method", "#/server", "#/roles", "#/roles/admin", "#/roles/ops", "viewer/x", "viewer@beta/p",
		"viewer/t#evidence/MCP02.schema.widened/a", "viewer@beta/t#evidence/MCP02.schema.widened/b"}
	if !slices.Equal(got, want) {
		t.Errorf("names\n got %q\nwant %q", got, want)
	}
	if r := l.Runs[0].Results[0]; r.Locations[0].PhysicalLocation.Region == nil || r.Locations[0].PhysicalLocation.Region.StartLine != 1 ||
		r.Locations[0].PhysicalLocation.ArtifactLocation.URI != lock.FileName {
		t.Errorf("method-changed location = %+v", r.Locations[0])
	}
}

// 64 findings of one rule on one line stay 64 alerts; evidence differing only in kind does
// too; the hash is sha256(ruleId NUL name); the output is byte-stable (D11, A6, A12).
func TestSARIFFingerprints(t *testing.T) {
	in := base()
	for i := range 64 {
		in.Findings = append(in.Findings, f(pd, rules.Medium, 7, "viewer/t#/inputSchema/properties/p"+string(rune('A'+i%26))+strings.Repeat("x", i/26), "t"))
	}
	in.Findings = append(in.Findings, f(pd, rules.Medium, 7, "viewer/t#/inputSchema/properties/~1"+tok, "t"))
	ev := func(kind string) surface.Evidence {
		return surface.Evidence{RuleID: "MCP02.schema.widened", Kind: kind, Key: "t", Digest: "sha256:00"}
	}
	in.Changes = []lock.Change{
		{Kind: "evidence-added", Role: "viewer", View: "default", Key: "t", New: ev("a")},
		{Kind: "evidence-added", Role: "viewer", View: "default", Key: "t", New: ev("b")},
	}
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged}
	in.Failing, in.Exit = []int{0, 1}, 1 // failing changes carry the exit, so no GATE.verdict (cli#80)
	out, l := renderSARIF(t, in)
	if bytes.Contains(out, []byte(tok)) {
		t.Error("the token reached the SARIF")
	}
	seen := map[string]bool{}
	for _, r := range l.Runs[0].Results {
		h := r.PartialFingerprints["primaryLocationLineHash"]
		sum := sha256.Sum256([]byte(r.RuleID + string(rune(0)) + r.fqn()))
		if h != hex.EncodeToString(sum[:]) {
			t.Errorf("%s %s: hash %s", r.RuleID, r.fqn(), h)
		}
		seen[h] = true
	}
	if len(seen) != 67 || len(l.Runs[0].Results) != 67 {
		t.Errorf("distinct hashes %d of %d results", len(seen), len(l.Runs[0].Results))
	}
	again, _ := renderSARIF(t, in)
	if !bytes.Equal(out, again) {
		t.Error("the same input gave different bytes")
	}
}

// GitHub ignores suppressions (upload check, 2026-11-15), so a suppressed finding is kept as a
// note: still reported (B8), never an error alert (D12, user).
func TestSARIFSuppressed(t *testing.T) {
	_, l := renderSARIF(t, docCases()["findings-mixed"])
	n := 0
	for _, r := range l.Runs[0].Results {
		if r.RuleID != "MCP02.schema.path-unbounded" {
			if r.Suppressions != nil {
				t.Errorf("%s: suppressions %v", r.RuleID, r.Suppressions)
			}
			continue
		}
		n++
		if r.Level != "note" || len(r.Suppressions) != 1 || r.Suppressions[0].Kind != "external" {
			t.Errorf("suppressed HIGH = %+v", r)
		}
	}
	if n != 1 {
		t.Fatalf("suppressed results = %d", n)
	}
}

// driver.rules comes from the results: the rule's own message (no detail), its fix, its OWASP ID
// when it has one; a change rule gets a static help text (D13, A7).
func TestSARIFDriverRules(t *testing.T) {
	_, l := renderSARIF(t, docCases()["findings-mixed"])
	got := map[string]sRule{}
	for _, r := range l.Runs[0].Tool.Driver.Rules {
		got[r.ID] = r
	}
	us := got["MCP02.schema.unconstrained-string"]
	if us.ShortDescription.Text != "msg MCP02.schema.unconstrained-string" || us.Help == nil ||
		us.Help.Text != "fix MCP02.schema.unconstrained-string" || us.Properties == nil || us.Properties.OWASP != "MCP02:2025" {
		t.Errorf("unconstrained-string rule = %+v", us)
	}
	if p := got[pd]; p.Properties != nil || p.ShortDescription.Text != "msg "+pd {
		t.Errorf("%s rule = %+v", pd, p)
	}
	for _, r := range l.Runs[0].Results {
		if r.RuleID == "MCP02.schema.unconstrained-string" && r.Message.Text != "msg MCP02.schema.unconstrained-string [exec-name]" {
			t.Errorf("message = %q", r.Message.Text)
		}
		if r.RuleID == pd && r.Properties.OWASP != "" {
			t.Errorf("%s owasp = %q", pd, r.Properties.OWASP)
		}
	}

	_, l = renderSARIF(t, docCases()["changed-tool-added"])
	r := l.Runs[0].Tool.Driver.Rules[0]
	if r.ID != "SURFACE.tool-added" || r.ShortDescription.Text != "surface change: tool-added" || r.Help == nil ||
		r.Help.Text != "Review the change; if it is intended, run fastassert lock --update and commit fastassert.lock." || r.Properties != nil {
		t.Errorf("change rule = %+v", r)
	}
}

// shown reports whether r may appear raw in text GitHub renders: no control, format, tag,
// variation-selector or non-ASCII space rune. Written out here, not taken from encode.
func shown(r rune) bool {
	return !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) && (r < 0xe0000 || r > 0xe007f) &&
		!unicode.Is(unicode.Variation_Selector, r) && (r <= 0x7f || !unicode.IsSpace(r)) && r != unicode.ReplacementChar
}

// The display name is escaped for GitHub, and the bytes hold no "##[" (A13).
func TestSARIFHostile(t *testing.T) {
	esc, rlo, tag, vs := string(rune(0x1b)), string(rune(0x202e)), string(rune(0xe0041)), string(rune(0xfe0f))
	for _, h := range []string{"##[group]x", esc + "[31mred", "a" + rlo + "b", "t" + tag + "g", "v" + vs, "nb" + string(rune(0xa0)) + "sp", "bad\xffutf8", "<script>&"} {
		in := base()
		in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged}
		in.Changes = []lock.Change{{Kind: "tool-added", Role: "viewer", View: "default", Key: h}}
		in.Findings = []Finding{f(pd, rules.Medium, 1, "viewer/"+h, h)}
		in.Exit = 1
		out, l := renderSARIF(t, in)
		if bytes.Contains(out, []byte("##[")) {
			t.Errorf("%q: raw ##[ in %s", h, out)
		}
		for _, r := range l.Runs[0].Results {
			for _, c := range r.fqn() {
				if !shown(c) {
					t.Errorf("%q: fullyQualifiedName %q holds %U", h, r.fqn(), c)
				}
			}
		}
	}
}

// A SARIF file alone tells a refused run and a run whose rules did not run from a clean one:
// code scanning closes every alert a new analysis lacks (cli#72 review).
func TestSARIFInvocation(t *testing.T) {
	for name, want := range map[string]struct {
		ok       bool
		exit     int
		rulesRan bool
	}{
		"findings-mixed":  {true, 1, true},
		"gate-unreadable": {false, 2, false},
		"rules-not-run":   {true, 0, false},
	} {
		_, l := renderSARIF(t, docCases()[name])
		run := l.Runs[0]
		if len(run.Invocations) != 1 || run.Invocations[0].ExecutionSuccessful != want.ok || run.Invocations[0].ExitCode != want.exit ||
			run.Properties.RulesRan != want.rulesRan {
			t.Errorf("%s: invocations %+v properties %+v, want %+v", name, run.Invocations, run.Properties, want)
		}
	}
}

// A gate failure that only a reason line carries (a view removed from the base lockfile) is one
// GATE.verdict error, so the SARIF does not look clean. It keys on the gate's own exit, not on
// levels: a non-failing HIGH under failOn: critical must not hide it, and a failing finding on a
// matching gate must not raise it (cli#80).
func TestSARIFGateVerdictResult(t *testing.T) {
	removed := lock.GateResult{Exit: 1, Status: lock.StatusChanged,
		Reasons: []string{`view "extra" of role "viewer" is in the base fastassert.lock and was removed`}}
	loose := []config.Change{{Key: "ci.failOn", Old: "high", New: "critical", Loosens: true}}
	type gvCase struct {
		in   DocInput
		want int
	}
	cases := map[string]gvCase{}
	in := base()
	in.Gate, in.Exit = removed, 1
	cases["removed view"] = gvCase{in, 1}

	in = base()
	in.Gate, in.Exit, in.FailOn = removed, 1, rules.Critical
	in.Findings = []Finding{f(pd, rules.High, 3, "viewer/a", "a")}
	cases["removed view, failOn critical, a non-failing high"] = gvCase{in, 1}

	in = base()
	in.Gate, in.Exit, in.Loosened = removed, 1, loose
	cases["removed view, loosening not strict"] = gvCase{in, 1}

	in = base()
	in.Gate = lock.GateResult{Exit: 1, Status: lock.StatusChanged, Reasons: []string{"loosening needs approval"}}
	in.Exit, in.Loosened, in.Strict = 1, loose, true
	cases["strict loosening is its own error"] = gvCase{in, 0}

	cases["failing surface change"] = gvCase{docCases()["changed-tool-added"], 0}

	in = base()
	in.FailOn, in.Exit = rules.Medium, 1
	in.Findings = []Finding{f(pd, rules.Medium, 3, "viewer/a", "a")}
	cases["failing medium on a matching gate"] = gvCase{in, 0}

	cases["exit 0"] = gvCase{base(), 0}

	in = base()
	in.Gate = lock.GateResult{Exit: 2, Status: lock.StatusUnreadable, Reasons: []string{"fastassert.lock is unreadable"}}
	in.Exit = 2
	cases["refused run"] = gvCase{in, 0}

	// A removed role is reported by its role-removed finding, which drops the reason line, so that
	// finding carries the gate; under --surface-only no rule ran and the reason line is back (cli#80).
	roleGone := lock.GateResult{Exit: 1, Status: lock.StatusChanged}
	in = base()
	in.Gate, in.Exit, in.FailOn = roleGone, 1, rules.Critical
	in.Findings = []Finding{f("MCP02.roles.role-removed", rules.High, 4, "admin", "")}
	cases["removed role carried by its finding"] = gvCase{in, 0}

	in = base()
	sup := f("MCP02.roles.role-removed", rules.High, 4, "admin", "")
	sup.Suppressed = true
	in.Gate, in.Exit, in.Findings = roleGone, 1, []Finding{sup}
	cases["a suppressed role-removed carries nothing"] = gvCase{in, 1}

	in = base()
	in.Gate, in.Exit, in.RulesRan = lock.GateResult{Exit: 1, Status: lock.StatusChanged,
		Reasons: []string{`role "admin" is in the base fastassert.lock and was removed`}}, 1, false
	cases["removed role under --surface-only"] = gvCase{in, 1}

	// A refused run reports no results, whatever the gate's own exit said (cli#80 review).
	in = base()
	in.Gate, in.Exit = removed, 2
	cases["gate exit 1 but run refused"] = gvCase{in, 0}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, l := renderSARIF(t, c.in)
			if c.in.Exit >= 2 && len(l.Runs[0].Results) != 0 {
				t.Errorf("a refused run reports results: %+v", l.Runs[0].Results)
			}
			var got []sResult
			for _, r := range l.Runs[0].Results {
				if r.RuleID == "GATE.verdict" {
					got = append(got, r)
				}
			}
			var rule *sRule
			for i, r := range l.Runs[0].Tool.Driver.Rules {
				if r.ID == "GATE.verdict" {
					rule = &l.Runs[0].Tool.Driver.Rules[i]
				}
			}
			if len(got) != c.want || (rule != nil) != (c.want > 0) {
				t.Fatalf("GATE.verdict results = %d (rule %v), want %d: %+v", len(got), rule != nil, c.want, l.Runs[0].Results)
			}
			if c.want == 0 {
				return
			}
			r := got[0]
			if r.Level != "error" || r.Message.Text != "The gate failed; the reasons are in the run log" || r.fqn() != lock.FileName ||
				r.Locations[0].PhysicalLocation.ArtifactLocation.URI != lock.FileName || r.Locations[0].PhysicalLocation.Region != nil {
				t.Errorf("result = %+v", r)
			}
			if rule.Help == nil || rule.Help.Text != "Read the gate's reasons in the run log and resolve each one" {
				t.Errorf("rule = %+v", rule)
			}
		})
	}
}

// TestSARIFRuleHelpIsDefault: a rule's help is its default fix even when the first finding of
// that rule carries a per-detail fix; JSON keeps each finding's own fix; GATE.config-loosened
// keeps its fix as help (cli#83, A1).
func TestSARIFRuleHelpIsDefault(t *testing.T) {
	const na = "MCP02.schema.not-analyzable"
	in := base()
	rep := f(na, rules.High, 3, "viewer/a#/inputSchema/properties/path", "a")
	rep.Detail, rep.Fix = "repeat-limit", "keep repeats small"
	other := f(na, rules.High, 4, "viewer/b#/inputSchema/properties/path", "b")
	other.Detail = "pattern-unanalysable"
	in.Findings = []Finding{rep, other}
	in.Loosened = []config.Change{{Key: "ignoreTools", Item: "x", New: "x", Loosens: true}}
	in.Exit = 1
	_, l := renderSARIF(t, in)
	help := map[string]string{}
	for _, r := range l.Runs[0].Tool.Driver.Rules {
		if r.Help != nil {
			help[r.ID] = r.Help.Text
		}
	}
	if help[na] != "fix "+na {
		t.Errorf("%s help = %q, want the default fix", na, help[na])
	}
	if help[Loosened] != loosenedFix {
		t.Errorf("%s help = %q", Loosened, help[Loosened])
	}
	_, m := render(t, in)
	var fixes []string
	for _, v := range field(t, m, "findings").([]any) {
		if field(t, v, "id") == na {
			fixes = append(fixes, field(t, v, "fix").(string))
		}
	}
	if !slices.Equal(fixes, []string{"keep repeats small", "fix " + na}) {
		t.Errorf("JSON fixes = %q", fixes)
	}
}
