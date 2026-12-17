package report

import (
	"io"
	"slices"
	"strings"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/encode"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Loosened is the ID of the finding a config change that loosens the gate becomes (D8).
const Loosened = "GATE.config-loosened"

const (
	loosenedMessage = "a change to fastassert.yaml loosens the CI gate"
	loosenedFix     = "revert the change, or make it in the base branch first; approvals arrive with the Action (v0.1.x)"
)

// DocInput is what audit hands NewDoc: everything it would print, as values (cli#72).
type DocInput struct {
	Version  string
	Now      time.Time
	Method   string
	Gate     lock.GateResult // the final verdict, after the base checks
	Wrote    bool            // a write-first wrote the lockfile: drop the "run fastassert lock --update" reasons
	Changes  []lock.Change
	Failing  []int           // indexes into Changes that fail the gate (lock.FailingChanges)
	Loosened []config.Change // config changes that loosen the gate
	Strict   bool            // the base config names approvers: loosenings fail
	RulesRan bool
	// RulesReason says why the rules did not run; "" when they ran.
	RulesReason  string
	RolesSkipped bool // the roles tool rules were skipped for want of a role order
	FailOn       rules.Severity
	Findings     []Finding // sorted, config applied
	Exit         int
	// Overrides are the overrides the rules ran with (cli#117), none when no rule ran; Pack
	// describes their rules, so SARIF lists each one in driver.rules even with no result.
	Overrides []config.Override
	Pack      rules.Pack
}

// Doc is the report document (schemaVersion 1). Field order is the wire order.
type Doc struct {
	SchemaVersion int          `json:"schemaVersion"`
	Fastassert    docTool      `json:"fastassert"`
	GeneratedAt   string       `json:"generatedAt"`
	Surface       docSurface   `json:"surface"`
	Rules         docRules     `json:"rules"`
	Findings      []docFinding `json:"findings"`
	Summary       docSummary   `json:"summary"`
	strict        bool
	gateExit      int // the gate's own exit, before findings: SARIF's GATE.verdict keys on it (cli#80)
}

type docTool struct {
	Version string `json:"version"`
}

type docSurface struct {
	Method     string      `json:"method"`
	VerifiedBy *string     `json:"verifiedBy"`
	Lockfile   string      `json:"lockfile"`
	Status     string      `json:"status"`
	Reasons    []string    `json:"reasons"`
	Changes    []docChange `json:"changes"`
}

type docChange struct {
	Kind         string `json:"kind"`
	Role         string `json:"role,omitempty"`
	View         string `json:"view,omitempty"`
	Key          string `json:"key,omitempty"`
	RuleID       string `json:"ruleId,omitempty"`
	EvidenceKind string `json:"evidenceKind,omitempty"`
	LockLine     *int   `json:"lockLine"`
	Fails        bool   `json:"fails"`
	// WhitespaceOnly marks a failing *-changed whose description differs only in indentation
	// (lock.WhitespaceOnly, B24); left out otherwise, so older documents are unchanged.
	WhitespaceOnly bool `json:"whitespaceOnly,omitempty"`
}

type docRules struct {
	Ran     bool     `json:"ran"`
	Reason  *string  `json:"reason"`
	FailOn  string   `json:"failOn"`
	Skipped []string `json:"skipped"`
	// Overrides are the overrides the rules ran with (cli#117, B25); left out when none.
	Overrides []docOverride `json:"overrides,omitempty"`
}

type docOverride struct {
	Rule     string                  `json:"rule"`
	Severity string                  `json:"severity,omitempty"`
	Params   map[string]docParamEdit `json:"params,omitempty"`
	Reason   string                  `json:"reason"`
	rule     sarifRule               // the overridden rule's descriptor (SARIF driver.rules)
}

type docParamEdit struct {
	Add    []string `json:"add,omitempty"`
	Remove []string `json:"remove,omitempty"`
}

type docFinding struct {
	ID         string      `json:"id"`
	OWASP      *string     `json:"owasp"`
	Severity   string      `json:"severity"`
	Engine     string      `json:"engine"`
	Location   docLocation `json:"location"`
	Message    string      `json:"message"`
	Fix        string      `json:"fix"`
	Suppressed bool        `json:"suppressed"`
	Overridden bool        `json:"overridden,omitempty"` // cli#117: left out when false
	rule       string      // the rule's own message, without the detail (SARIF driver.rules)
	ruleFix    string      // the rule's default fix, not a per-detail one (SARIF help, cli#83)
}

type docLocation struct {
	File    string `json:"file"`
	Line    *int   `json:"line"`
	Pointer string `json:"pointer"`
}

type docSummary struct {
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Info       int `json:"info"`
	Suppressed int `json:"suppressed"`
	Failing    int `json:"failing"`
	Exit       int `json:"exit"`
}

func line(n int) *int {
	if n < 1 {
		return nil
	}
	return &n
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// DropUpdateHint returns reasons without the "run fastassert lock --update" lines when audit wrote
// the lockfile itself. The text verdict and NewDoc both call it, so the filter exists once (cli#80).
func DropUpdateHint(reasons []string, wrote bool) []string {
	out := make([]string, 0, len(reasons))
	for _, s := range reasons {
		if wrote && strings.HasSuffix(s, "run fastassert lock --update") {
			continue
		}
		out = append(out, s)
	}
	return out
}

// NewDoc builds the document. Every string from the server or a lockfile passes secrets.Redact
// here, so no renderer can skip it; JSON stays data (A13). A verdict that exits 2 or more reports
// its status, reasons and exit only (A4).
func NewDoc(in DocInput) Doc {
	r := secrets.Redact
	d := Doc{
		SchemaVersion: 1,
		Fastassert:    docTool{Version: in.Version},
		GeneratedAt:   in.Now.UTC().Format("2006-01-02T15:04:05Z"),
		Surface: docSurface{Method: in.Method, Lockfile: lock.FileName, Status: in.Gate.Status,
			Reasons: []string{}, Changes: []docChange{}},
		Rules:    docRules{Ran: in.RulesRan, Reason: strp(in.RulesReason), FailOn: in.FailOn.String(), Skipped: []string{}},
		Findings: []docFinding{},
		strict:   in.Strict,
	}
	for _, s := range DropUpdateHint(in.Gate.Reasons, in.Wrote) {
		d.Surface.Reasons = append(d.Surface.Reasons, r(s))
	}
	if in.Exit >= 2 {
		d.Rules = docRules{Reason: strp("not reported: the gate refused the run (" + in.Gate.Status + ")"),
			FailOn: in.FailOn.String(), Skipped: []string{}}
		d.Summary.Exit = in.Exit
		return d
	}
	d.gateExit = in.Gate.Exit // only a reported run can carry a GATE.verdict (cli#80 review)
	if in.RolesSkipped {
		d.Rules.Skipped = append(d.Rules.Skipped, "roles: no role order in the base")
	}
	if in.RulesRan {
		d.Rules.Overrides = docOverrides(in.Overrides, in.Pack)
	}
	failing := make(map[int]bool, len(in.Failing)) // a scan of in.Failing per change was quadratic (cli#80)
	for _, i := range in.Failing {
		failing[i] = true
	}
	ws := lock.WhitespaceOnly(in.Changes)
	for i, c := range in.Changes {
		dc := docChange{Kind: c.Kind, Role: r(c.Role), View: r(c.View), Key: r(c.Key), LockLine: line(c.LockLine),
			Fails: failing[i], WhitespaceOnly: failing[i] && ws[i]}
		for _, e := range []any{c.Old, c.New} {
			if ev, ok := e.(surface.Evidence); ok {
				dc.RuleID, dc.EvidenceKind = r(ev.RuleID), r(ev.Kind)
			}
		}
		d.Surface.Changes = append(d.Surface.Changes, dc)
	}
	t := tally(in.Findings, in.FailOn)
	fs := slices.Clone(in.Findings)
	for _, c := range in.Loosened {
		ptr := c.Key
		if c.Item != "" {
			ptr += "/" + c.Item
		}
		fs = append(fs, Finding{ID: Loosened, Engine: "fastassert", Message: loosenedMessage, Fix: loosenedFix,
			Severity: rules.High, Location: Location{File: config.FileName, Pointer: ptr}})
		t.Sev[rules.High]++
		if in.Strict {
			t.Failing++
		}
	}
	Sort(fs)
	for _, f := range fs {
		msg := f.Message
		if f.Detail != "" {
			msg += " [" + f.Detail + "]"
		}
		var owasp *string
		if !strings.HasPrefix(f.ID, "SURFACE.") && !strings.HasPrefix(f.ID, "GATE.") {
			owasp = strp(f.OWASP)
		}
		ruleFix := f.RuleFix
		if ruleFix == "" { // a finding not made by FromRule (GATE.config-loosened)
			ruleFix = f.Fix
		}
		d.Findings = append(d.Findings, docFinding{ID: f.ID, OWASP: owasp, Severity: f.Severity.String(), Engine: f.Engine,
			Location: docLocation{File: f.Location.File, Line: line(f.Location.Line), Pointer: r(f.Location.Pointer)},
			Message:  msg, Fix: f.Fix, Suppressed: f.Suppressed, Overridden: f.Overridden, rule: f.Message, ruleFix: ruleFix})
	}
	d.Summary = docSummary{Critical: t.Sev[rules.Critical], High: t.Sev[rules.High], Medium: t.Sev[rules.Medium],
		Low: t.Sev[rules.Low], Info: t.Sev[rules.Info], Suppressed: t.Suppressed, Failing: t.Failing, Exit: in.Exit}
	return d
}

// docOverrides is ovs as the document lists them, the words and the reason redacted (a sensitive
// path word is free text, so it may hold a token).
func docOverrides(ovs []config.Override, p rules.Pack) []docOverride {
	var out []docOverride
	for _, o := range ovs {
		d := docOverride{Rule: o.Rule, Severity: o.Severity, Reason: secrets.Redact(o.Reason)}
		for k, e := range o.Params {
			if d.Params == nil {
				d.Params = map[string]docParamEdit{}
			}
			d.Params[k] = docParamEdit{Add: redactAll(e.Add), Remove: redactAll(e.Remove)}
		}
		r := p[o.Rule]
		d.rule = sarifRule{ID: o.Rule, ShortDescription: sarifText{r.Message}}
		if r.Fix != "" {
			d.rule.Help = &sarifText{r.Fix}
		}
		if r.OWASP != "" && !strings.HasPrefix(o.Rule, "SURFACE.") {
			d.rule.Properties = &sarifOWASP{r.OWASP}
		}
		out = append(out, d)
	}
	return out
}

// redactAll is ws with each word redacted; nil stays nil (the lists are omitempty).
func redactAll(ws []string) []string {
	var out []string
	for _, w := range ws {
		out = append(out, secrets.Redact(w))
	}
	return out
}

// WriteJSON writes d as one compact line through encode.JSON, in one Write.
func WriteJSON(w io.Writer, d Doc) error {
	b, err := encode.JSON(d)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
