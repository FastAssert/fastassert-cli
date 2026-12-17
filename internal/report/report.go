// Package report holds the finding model and what is done with findings before they are shown:
// ignoreTools and suppressions from the effective config, sorting, the text output and the exit
// code. Rule families produce findings; this package never decides what is found. RedactRun is
// the redaction pass over a run, before anything is compared, reported or written (cli#39).
package report

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// MaxPerRule is how many findings of one rule the text output shows in each severity section.
const MaxPerRule = 20

// Location says where a finding anchors: a file, its 1-based line (0 when unknown) and a
// pointer such as role/tool or role@view/tool#/json/pointer.
type Location struct {
	File    string
	Line    int
	Pointer string
}

// Finding is one rule result. The first eight fields are the report's; Tool is the tool the
// finding is about (empty when none) and only drives ignoreTools.
type Finding struct {
	ID, OWASP, Engine, Message, Fix string
	// Detail is a fixed code from the matcher (never server text); empty for most findings.
	Detail     string
	Severity   rules.Severity
	Location   Location
	Suppressed bool
	// Overridden marks a finding of a rule the effective config overrides (cli#117, B25).
	Overridden bool
	Tool       string
	// RuleFix is the rule's default fix; Fix may be a per-detail one (cli#83). SARIF help reads it.
	RuleFix string
}

// Loc is a location in the lockfile at line (0 when unknown) with pointer. It lives here, not in
// package rules with LineOr and Scoped, because rules cannot import report.
func Loc(line int, pointer string) Location {
	return Location{File: lock.FileName, Line: line, Pointer: pointer}
}

// FromRule makes a finding of rule r at loc.
func FromRule(r rules.Rule, loc Location, tool string) Finding {
	return Finding{ID: r.ID, OWASP: r.OWASP, Engine: "fastassert", Message: r.Message, Fix: r.Fix,
		Severity: r.Severity, Location: loc, Tool: tool, RuleFix: r.Fix}
}

// Apply returns fs with the config applied: a finding on an ignoreTools tool becomes Info, and
// a suppression whose rule and location equal the finding's ID and pointer marks it suppressed
// while today (a UTC date) is not after the suppression's expiry. A nil cfg changes nothing.
func Apply(fs []Finding, cfg *config.Config, today time.Time) []Finding {
	if cfg == nil {
		return slices.Clone(fs)
	}
	out := Override(fs, cfg.Overrides)
	for i := range out {
		f := &out[i]
		if f.Tool != "" && slices.Contains(cfg.IgnoreTools, f.Tool) {
			f.Severity = rules.Info
		}
		for _, s := range cfg.Suppressions {
			if s.Rule == f.ID && s.Location == f.Location.Pointer && !today.After(s.Expires) {
				f.Suppressed = true
			}
		}
	}
	return out
}

// Sort orders findings by file, line, rule ID and pointer.
func Sort(fs []Finding) {
	slices.SortStableFunc(fs, compare)
}

func compare(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(a.Location.File, b.Location.File),
		cmp.Compare(a.Location.Line, b.Location.Line),
		cmp.Compare(a.ID, b.ID),
		cmp.Compare(a.Location.Pointer, b.Location.Pointer),
	)
}

// counts reports whether f sets the exit code: unsuppressed, above Info, at or above failOn.
// Info never fails, whatever failOn says.
func counts(f Finding, failOn rules.Severity) bool {
	return !f.Suppressed && f.Severity > rules.Info && f.Severity >= failOn
}

// Exit is 1 when any finding counts against failOn, else 0.
func Exit(fs []Finding, failOn rules.Severity) int {
	if slices.ContainsFunc(fs, func(f Finding) bool { return counts(f, failOn) }) {
		return 1
	}
	return 0
}

// WriteText is WriteTextTo with a plain printer on w and its own Spacer, so it starts with its
// first line.
func WriteText(w io.Writer, fs []Finding, failOn rules.Severity, all bool) {
	WriteTextTo(Printer{W: w, Spacer: &Spacer{}}, fs, failOn, all)
}

// WriteTextTo prints the findings block: nothing for no findings; else one section (p.Section)
// per severity, CRITICAL down to LOW (INFO too with all), each a heading and its rules in ID
// order, then one section for the fold lines, the hint and the summary. Per (section, rule) the
// findings are sorted (those that count against failOn first, then compare), cut to MaxPerRule
// unless all, and only then grouped by Fix in order of first appearance: each group's location
// lines (locationLines), then its fix line; a cut ends with "and <n> more <id>". Without all,
// suppressed findings above INFO and every INFO finding are not listed but counted on one line
// each, and when a listed finding's rule can be suppressed (config.Suppressible) one hint line
// says --all prints its location. The summary line counts
// every finding. Every line goes through p (redacted and encoded); messages and fixes come from
// the embedded pack.
func WriteTextTo(p Printer, fs []Finding, failOn rules.Severity, all bool) {
	if len(fs) == 0 {
		return
	}
	multi := multiScope(fs)
	var listed [rules.Critical + 1]map[string][]Finding
	suppressed, info := map[string]int{}, map[string]int{}
	suppressible := false
	for _, f := range fs {
		switch {
		case !all && f.Severity == rules.Info:
			info[f.ID]++
		case !all && f.Suppressed:
			suppressed[f.ID]++
		case f.Severity < rules.Info || f.Severity > rules.Critical:
			// no rule makes such a severity; it is still counted on the summary line
		default:
			if listed[f.Severity] == nil {
				listed[f.Severity] = map[string][]Finding{}
			}
			listed[f.Severity][f.ID] = append(listed[f.Severity][f.ID], f)
			suppressible = suppressible || config.Suppressible(f.ID)
		}
	}
	for sev := rules.Critical; sev >= rules.Info; sev-- {
		if len(listed[sev]) > 0 {
			p.Section()
			writeSection(p, sev, listed[sev], failOn, multi, all)
		}
	}
	p.Section()
	if line := foldLine(suppressed); line != "" {
		p.Line("", Plain, "suppressed: "+line)
	}
	if line := foldLine(info); line != "" {
		p.Line("info", Dim, ": "+strings.Replace(line, " (", " hidden (", 1))
	}
	if suppressible && !all {
		p.Line("", Plain, "--all prints the location to suppress")
	}
	t := tally(fs, failOn)
	p.Line("findings", Bold, fmt.Sprintf(": %d (critical %d, high %d, medium %d, low %d, info %d), %d suppressed, %d at or above %s",
		len(fs), t.Sev[rules.Critical], t.Sev[rules.High], t.Sev[rules.Medium], t.Sev[rules.Low], t.Sev[rules.Info],
		t.Suppressed, t.Failing, failOn))
}

// writeSection prints one severity's heading and its rule groups (see WriteTextTo).
func writeSection(p Printer, sev rules.Severity, byRule map[string][]Finding, failOn rules.Severity, multi, all bool) {
	n, s := 0, 0
	for _, group := range byRule {
		for _, f := range group {
			if f.Suppressed {
				s++
			} else {
				n++
			}
		}
	}
	var parts []string
	failing := sev > rules.Info && sev >= failOn
	if n > 0 {
		if failing {
			parts = append(parts, strconv.Itoa(n)+" failing")
		} else {
			parts = append(parts, strconv.Itoa(n))
		}
	}
	if s > 0 {
		parts = append(parts, strconv.Itoa(s)+" suppressed")
	}
	head := ": " + strings.Join(parts, ", ")
	switch {
	case sev == rules.Info:
	case failing:
		head += " (failOn " + failOn.String() + ")"
	default:
		head += ", below failOn " + failOn.String()
	}
	p.Line(strings.ToUpper(sev.String()), SeverityStyle(sev), head)

	ids := slices.Sorted(maps.Keys(byRule))
	for _, id := range ids {
		group := slices.Clone(byRule[id])
		slices.SortStableFunc(group, func(a, b Finding) int {
			ca, cb := counts(a, failOn), counts(b, failOn)
			if ca != cb {
				if ca {
					return -1
				}
				return 1
			}
			return compare(a, b)
		})
		shown := group
		if !all && len(shown) > MaxPerRule {
			shown = shown[:MaxPerRule]
		}
		p.Indented("  ", id, Bold, ": "+shown[0].Message)
		lines := locationLines(shown, multi, all)
		var fixes []string
		byFix := map[string][]int{}
		for i, f := range shown {
			if _, ok := byFix[f.Fix]; !ok {
				fixes = append(fixes, f.Fix)
			}
			byFix[f.Fix] = append(byFix[f.Fix], i)
		}
		for _, fix := range fixes {
			for _, i := range byFix[fix] {
				p.Line("", Plain, lines[i])
			}
			p.Indented("    ", "fix:", Green, " "+fix)
		}
		if cut := len(group) - len(shown); cut > 0 {
			p.Line("", Plain, "    and "+strconv.Itoa(cut)+" more "+id+"; --all lists them")
		}
	}
}

// foldLine is "<n> (<id> <k>, …); --all shows them" for the counts by rule ID, IDs sorted; ""
// when there are none.
func foldLine(byID map[string]int) string {
	if len(byID) == 0 {
		return ""
	}
	total := 0
	var parts []string
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		total += byID[id]
		parts = append(parts, id+" "+strconv.Itoa(byID[id]))
	}
	return strconv.Itoa(total) + " (" + strings.Join(parts, ", ") + "); --all shows them"
}

// Failing is how many findings count against failOn: the summary line's last count.
func Failing(fs []Finding, failOn rules.Severity) int { return tally(fs, failOn).Failing }

// tallies counts findings by severity (suppressed ones too), the suppressed ones, and those that
// count against failOn.
type tallies struct {
	Sev                 [5]int
	Suppressed, Failing int
}

// tally is the count the text summary line and the document's summary share.
func tally(fs []Finding, failOn rules.Severity) tallies {
	var t tallies
	for _, f := range fs {
		if f.Severity >= rules.Info && f.Severity <= rules.Critical {
			t.Sev[f.Severity]++
		}
		if f.Suppressed {
			t.Suppressed++
		}
		if counts(f, failOn) {
			t.Failing++
		}
	}
	return t
}
