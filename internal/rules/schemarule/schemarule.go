package schemarule

import (
	"fmt"
	"slices"

	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// The rule IDs this family runs.
const (
	UnconstrainedString  = "MCP02.schema.unconstrained-string"
	PathUnbounded        = "MCP02.schema.path-unbounded"
	URLUnbounded         = "MCP02.schema.url-unbounded"
	AdditionalProperties = "MCP02.schema.additional-properties"
	NotAnalyzable        = "MCP02.schema.not-analyzable"
	Widened              = "MCP02.schema.widened"
)

// Detail codes: the closed set a finding's Detail may hold. Never server text.
const (
	detailExecName        = "exec-name"
	detailDestructiveTool = "destructive-hint"
	detailNoteField       = "note-field"
	detailNoPattern       = "no-pattern"
	detailNoPrefix        = "no-prefix"
	detailDotDot          = "pattern-admits-dotdot"
	detailNoHost          = "no-host"
	detailFileName        = "file-name" // cli#21: path-unbounded on a filename, MEDIUM
	detailUnanalysable    = "pattern-unanalysable"
	detailRepeatLimit     = "repeat-limit"
	detailCheckBudget     = "check-budget"
	detailRefDepth        = "ref-depth"
	detailExpanded        = "expanded-too-large"
	detailBadRef          = "bad-ref"
	detailRefUnfollowed   = "ref-unfollowed"
	detailBadSchema       = "bad-schema"
	detailBadType         = "bad-type"
	detailFindingsCapped  = "findings-capped"

	// widened (each <bound keyword>-relaxed and -removed is also in the set; see init).
	detailTypeGrew        = "type-grew"
	detailEnumGrew        = "enum-grew"
	detailEnumRemoved     = "enum-removed"
	detailConstRemoved    = "const-removed"
	detailRequiredDropped = "required-dropped"
	detailAPOpened        = "additionalProperties-opened"
	detailUPOpened        = "unevaluatedProperties-opened"
	detailCannotProve     = "cannot-prove-narrower"
)

// details is the closed set of detail codes.
var details = map[string]bool{
	detailExecName: true, detailDestructiveTool: true, detailNoteField: true, detailNoPattern: true, detailNoPrefix: true,
	detailDotDot: true, detailNoHost: true, detailFileName: true, detailUnanalysable: true, detailRepeatLimit: true, detailCheckBudget: true,
	detailRefDepth: true, detailExpanded: true, detailBadRef: true, detailRefUnfollowed: true,
	detailBadSchema: true, detailBadType: true, detailFindingsCapped: true,
	detailTypeGrew: true, detailEnumGrew: true, detailEnumRemoved: true, detailConstRemoved: true,
	"pattern-removed": true, "format-removed": true, detailRequiredDropped: true, detailAPOpened: true,
	detailUPOpened: true, detailCannotProve: true,
}

// init adds <keyword>-relaxed and <keyword>-removed for each bound keyword widened names.
func init() {
	for _, f := range families {
		for _, k := range []string{f.incl, f.excl} {
			if k != "" {
				details[k+"-relaxed"] = true
				details[k+"-removed"] = true
			}
		}
	}
}

// Budgets. The walk budget is per (role, view); the pattern counter and the credit counter
// (patterns on other strings, cli#83) are per Check, each with its own count.
const (
	walkBudgetSize    = 32 << 20
	patternBudgetSize = 2_000_000
)

// Check runs the family's rules over every in-scope (role, view) file of in.Run: widened first
// (a changed tool is judged before the budgets can run out), then the static rules, then one
// finding per pointer by precedence (resolve). It errors only when a rule is missing from the
// pack (it is embedded, so a missing one is a broken binary).
func Check(in rules.Input, p rules.Pack) ([]report.Finding, error) {
	pk := map[string]rules.Rule{}
	for _, id := range []string{UnconstrainedString, PathUnbounded, URLUnbounded, AdditionalProperties, NotAnalyzable, Widened} {
		r, ok := p[id]
		if !ok {
			return nil, fmt.Errorf("rule pack lacks %s", id)
		}
		pk[id] = r
	}
	out := widenedFindings(in, p)
	if in.Run != nil {
		c := &checker{in: in, pack: p, rule: pk, patterns: &patternBudget{left: patternBudgetSize}, cache: map[patternKey]verdict{},
			credits: &patternBudget{left: patternBudgetSize}, creditCache: map[string]verdict{}, off: in.Off()}
		for _, f := range in.Run.Files {
			if in.Scope != nil && !slices.Contains(in.Scope, f.Role) {
				continue
			}
			out = append(out, c.file(f)...)
		}
	}
	return resolve(report.Override(out, in.Overrides())), nil
}

// rank orders findings at one pointer, lowest wins: a proven (HIGH) widened, not-analyzable,
// a HIGH path-unbounded, a HIGH unconstrained-string, a MEDIUM [file-name] path-unbounded, an
// unprovable (MEDIUM) widened, url-unbounded (MEDIUM since cli#99, so it no longer hides a
// MEDIUM widened), a MEDIUM or INFO unconstrained-string, additional-properties. path, url and
// exec are exclusive by name class, except at a tool root, where each rule's findings-capped
// summary sits: there a MEDIUM path must not hide a HIGH exec-name.
func rank(f report.Finding) int {
	switch f.ID {
	case Widened:
		if f.Severity >= rules.High {
			return 0
		}
		return 5
	case NotAnalyzable:
		return 1
	case PathUnbounded:
		if f.Severity >= rules.High {
			return 2
		}
		return 4
	case UnconstrainedString:
		if f.Severity >= rules.High {
			return 3
		}
		return 7
	case URLUnbounded:
		return 6
	case AdditionalProperties:
		return 8
	}
	return 9
}

// resolve keeps one finding per pointer, the one better puts first (the earliest on a tie), in
// the order the pointers first appear.
func resolve(fs []report.Finding) []report.Finding {
	best := map[string]int{} // pointer -> index into out
	var out []report.Finding
	for _, f := range fs {
		i, ok := best[f.Location.Pointer]
		if !ok {
			best[f.Location.Pointer] = len(out)
			out = append(out, f)
			continue
		}
		if better(f, out[i]) {
			out[i] = f
		}
	}
	return out
}

// better reports whether a beats b at one pointer: rank alone, unless an override changed either
// one, when the more severe wins first, so a capped rule never hides a finding above its cap.
func better(a, b report.Finding) bool {
	if (a.Overridden || b.Overridden) && a.Severity != b.Severity {
		return a.Severity > b.Severity
	}
	return rank(a) < rank(b)
}
