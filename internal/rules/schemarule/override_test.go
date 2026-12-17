package schemarule

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// checkOv runs Check the way audit does with overrides: on the edited pack, with the config.
func checkOv(t *testing.T, ovs []config.Override, tools ...string) []fnd {
	t.Helper()
	p := corePack(t)
	if err := rules.CheckOverrides(p, ovs); err != nil {
		t.Fatal(err)
	}
	in := rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tools...)}},
		Config: &config.Config{Overrides: ovs}}
	fs, err := Check(in, rules.WithOverrides(p, ovs))
	if err != nil {
		t.Fatal(err)
	}
	return summarize(fs)
}

func sev(rule, s string) []config.Override {
	return []config.Override{{Rule: rule, Severity: s, Reason: "r"}}
}

// TestOverrideBeforeResolve (cli#117): a cap or off applies before the
// family keeps one finding per pointer, so the kept finding is never less severe than another
// finding the family made there.
func TestOverrideBeforeResolve(t *testing.T) {
	d := `{"name":"t","annotations":{"destructiveHint":true},"inputSchema":` +
		closed(`"file_path":{"type":"string"},"link_url":{"type":"string"}`) + `}`
	pathOff := g(idU, "medium", "destructive-hint", "/properties/file_path")
	urlOff := g(idU, "medium", "destructive-hint", "/properties/link_url")
	urlKept := g(idL, "medium", "no-pattern", "/properties/link_url")
	for _, c := range []struct {
		name string
		ovs  []config.Override
		want []fnd
	}{
		{"none", nil, []fnd{g(idP, "high", "no-pattern", "/properties/file_path"), urlKept}},
		{"path off", sev(idP, "off"), []fnd{pathOff, urlKept}},
		{"path low", sev(idP, "low"), []fnd{pathOff, urlKept}},
		{"path info", sev(idP, "info"), []fnd{pathOff, urlKept}},
		{"path medium ties, rank keeps path", sev(idP, "medium"), []fnd{g(idP, "medium", "no-pattern", "/properties/file_path"), urlKept}},
		{"url off", sev(idL, "off"), []fnd{g(idP, "high", "no-pattern", "/properties/file_path"), urlOff}},
		{"url info", sev(idL, "info"), []fnd{g(idP, "high", "no-pattern", "/properties/file_path"), urlOff}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := checkOv(t, c.ovs, d); !slices.Equal(got, c.want) {
				t.Errorf("got  %v\nwant %v", got, c.want)
			}
		})
	}
}

// TestOverrideKeepsOtherSummary: 70 path and 70 command parameters fill the per-rule caps, and
// every rule's findings-capped summary sits at the tool root. Off or a cap on path-unbounded must
// not hide the HIGH exec-name summary.
func TestOverrideKeepsOtherSummary(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 70; i++ {
		fmt.Fprintf(&b, `"p%d_path":{"type":"string"},"c%d_command":{"type":"string"},`, i, i)
	}
	tl := tool(closed(strings.TrimSuffix(b.String(), ",")))
	atRoot := func(fs []fnd) []fnd {
		var r []fnd
		for _, f := range fs {
			if f.Pointer == root {
				r = append(r, f)
			}
		}
		return r
	}
	if got := atRoot(checkOv(t, nil, tl)); !slices.Equal(got, []fnd{g(idP, "high", "findings-capped", "")}) {
		t.Fatalf("baseline root = %v", got)
	}
	for _, s := range []string{"off", "medium", "low"} {
		if got := atRoot(checkOv(t, sev(idP, s), tl)); !slices.Equal(got, []fnd{g(idU, "high", "findings-capped", "")}) {
			t.Errorf("path-unbounded %s: root = %v, want the exec-name summary", s, got)
		}
	}
}

// TestResolveSeverityFirstWhenOverridden: without an override, rank alone decides (unchanged);
// with one involved, severity decides first and rank breaks ties.
func TestResolveSeverityFirstWhenOverridden(t *testing.T) {
	at := func(id string, s rules.Severity, ov bool) report.Finding {
		return report.Finding{ID: id, Severity: s, Overridden: ov, Location: report.Location{Pointer: "x"}}
	}
	for _, c := range []struct {
		name string
		in   []report.Finding
		want string
	}{
		{"rank alone", []report.Finding{at(idU, rules.Medium, false), at(idP, rules.Low, false)}, idP},
		{"overridden lower loses", []report.Finding{at(idU, rules.Medium, false), at(idP, rules.Low, true)}, idU},
		{"overridden tie, rank", []report.Finding{at(idU, rules.Medium, false), at(idP, rules.Medium, true)}, idP},
		{"overridden higher wins", []report.Finding{at(idP, rules.Medium, true), at(idU, rules.High, false)}, idU},
	} {
		if got := resolve(c.in); len(got) != 1 || got[0].ID != c.want {
			t.Errorf("%s: kept %+v, want %s", c.name, got, c.want)
		}
	}
}

// fullTools are maxFindings/maxPerTool tools of maxPerTool free-text parameters: INFO
// unconstrained-string findings that spend a (role, view)'s whole finding allowance.
func fullTools() []string {
	props := make([]string, maxPerTool)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%02d":{"type":"string"}`, i)
	}
	tools := make([]string, maxFindings/maxPerTool)
	for i := range tools {
		tools[i] = named(fmt.Sprintf("t%04d", i), closed(strings.Join(props, ",")))
	}
	return tools
}

// TestOffSpendsNoAllowance (finding 1): a rule an override turns off emits
// nothing, so its matches do not spend the allowance and push later tools' findings into
// findings-capped summaries.
func TestOffSpendsNoAllowance(t *testing.T) {
	tools := append(fullTools(), named("z", closed(`"file_path":{"type":"string"}`)))
	var z []fnd
	for _, f := range checkOv(t, sev(idU, "off"), tools...) {
		if strings.HasPrefix(f.Pointer, "viewer/z#") {
			z = append(z, f)
		}
	}
	if want := []fnd{gt("z", idP, "high", "no-pattern", "/properties/file_path")}; !slices.Equal(z, want) {
		t.Errorf("tool z: %v, want %v", z, want)
	}
}

// TestSpentAllowanceKeepsHighOverMediumPath (finding 1; the bug predates
// cli#117): with the allowance spent, a tool's findings become one findings-capped summary per
// rule at its root. A MEDIUM [file-name] path summary must not hide a HIGH exec-name one there.
func TestSpentAllowanceKeepsHighOverMediumPath(t *testing.T) {
	tools := append(fullTools(), named("z", closed(`"a_filename":{"type":"string"},"cmd":{"type":"string"}`)))
	var z []fnd
	for _, f := range checkOv(t, nil, tools...) {
		if strings.HasPrefix(f.Pointer, "viewer/z#") {
			z = append(z, f)
		}
	}
	if want := []fnd{gt("z", idU, "high", "findings-capped", "")}; !slices.Equal(z, want) {
		t.Errorf("tool z: %v, want %v", z, want)
	}
}
