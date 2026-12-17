package report

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"slices"

	"github.com/FastAssert/fastassert-cli/internal/encode"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	changeHelp  = "Review the change; if it is intended, run fastassert lock --update and commit fastassert.lock."
	// gateVerdict is the result for a gate failure no other result carries (cli#80).
	gateVerdict = "GATE.verdict"
	// roleRemoved is rolesrule.RoleRemoved (that package imports this one). The finding stands
	// in for the gate's reason line, which judgeAgainstBase then drops (cli#80 review).
	roleRemoved = "MCP02.roles.role-removed"
	verdictMsg  = "The gate failed; the reasons are in the run log"
	verdictHelp = "Read the gate's reasons in the run log and resolve each one"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
	Properties  sarifRunProps     `json:"properties"`
}

// sarifInvocation and rulesRan let a SARIF consumer tell a refused run (exit 2 or more) or one
// whose rules did not run from a clean one: code scanning closes every alert a new analysis
// lacks, so such a run must not be uploaded as if complete (cli#72 review).
type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
	ExitCode            int  `json:"exitCode"`
	// RuleConfigurationOverrides are the config's overrides (cli#117, B25); left out when none.
	RuleConfigurationOverrides []sarifConfigOverride `json:"ruleConfigurationOverrides,omitempty"`
}

// sarifConfigOverride is a SARIF 2.1.0 configurationOverride (§3.51).
type sarifConfigOverride struct {
	Descriptor    sarifDescriptorRef `json:"descriptor"`
	Configuration sarifReportingCfg  `json:"configuration"`
	Properties    sarifOverrideProps `json:"properties"`
}

type sarifDescriptorRef struct {
	ID string `json:"id"`
}

// sarifReportingCfg is a reportingConfiguration (§3.50): enabled false for off, the level of a
// cap, and the word-list edits as parameters.
type sarifReportingCfg struct {
	Enabled    *bool                   `json:"enabled,omitempty"`
	Level      string                  `json:"level,omitempty"`
	Parameters map[string]docParamEdit `json:"parameters,omitempty"`
}

type sarifOverrideProps struct {
	Reason   string `json:"reason"`
	Severity string `json:"severity,omitempty"`
}

type sarifRunProps struct {
	RulesRan bool `json:"rulesRan"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string      `json:"id"`
	ShortDescription sarifText   `json:"shortDescription"`
	Help             *sarifText  `json:"help,omitempty"`
	Properties       *sarifOWASP `json:"properties,omitempty"`
}

type sarifOWASP struct {
	OWASP string `json:"owasp"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          *sarifProps        `json:"properties,omitempty"`
}

type sarifProps struct {
	Severity string `json:"severity"`
	OWASP    string `json:"owasp,omitempty"`
}

type sarifSuppression struct {
	Kind string `json:"kind"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical  `json:"physicalLocation"`
	LogicalLocations []sarifLogical `json:"logicalLocations"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
}

// changeName is a change's distinct logical name (A6), before display escaping.
func changeName(c docChange) string {
	switch c.Kind {
	case "method-changed":
		return "#/method"
	case "server-changed":
		return "#/server"
	case "roles-reordered", "role-added", "role-removed":
		if c.Role == "" {
			return "#/roles"
		}
		return "#/roles/" + c.Role
	}
	n := rules.Scoped(c.Role, c.View) + "/" + c.Key
	if c.RuleID != "" {
		n += "#evidence/" + c.RuleID + "/" + c.EvidenceKind
	}
	return n
}

func severityLevel(s string) string {
	switch s {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}

// gateCarried reports whether a result already carries the gate's failure: a change that fails
// it, a loosening in strict mode, or an unsuppressed role-removed finding. That finding is always
// HIGH, unsuppressible and immune to ignoreTools, so it is an error alert even under
// failOn: critical, and it replaced the reason line GATE.verdict would point at (cli#80).
func gateCarried(d Doc) bool {
	for _, c := range d.Surface.Changes {
		if c.Fails {
			return true
		}
	}
	for _, f := range d.Findings {
		if f.ID == Loosened && d.strict || f.ID == roleRemoved && !f.Suppressed {
			return true
		}
	}
	return false
}

// WriteSARIF writes d as one SARIF 2.1.0 run on one compact line, in one Write: surface changes
// first, then findings. Message text is static; server text sits only in the logical location's
// name, escaped for display, which also feeds the fingerprint (D9–D13, A5–A7, A13).
func WriteSARIF(w io.Writer, d Doc) error {
	byID := map[string]sarifRule{}
	results := []sarifResult{}
	add := func(rule sarifRule, level, msg, uri string, ln *int, name string, props *sarifProps, suppressed bool) {
		if _, ok := byID[rule.ID]; !ok {
			byID[rule.ID] = rule
		}
		name = encode.Text(name)
		sum := sha256.Sum256([]byte(rule.ID + "\x00" + name))
		loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: uri}},
			LogicalLocations: []sarifLogical{{FullyQualifiedName: name}}}
		if ln != nil {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: *ln}
		}
		r := sarifResult{RuleID: rule.ID, Level: level, Message: sarifText{msg}, Locations: []sarifLocation{loc},
			PartialFingerprints: map[string]string{"primaryLocationLineHash": hex.EncodeToString(sum[:])}, Properties: props}
		if suppressed {
			r.Suppressions = []sarifSuppression{{Kind: "external"}}
		}
		results = append(results, r)
	}
	for _, c := range d.Surface.Changes {
		ruleMsg := "surface change: " + c.Kind
		msg := ruleMsg
		if c.WhitespaceOnly { // static text; the rule keeps its own (B24)
			msg += " (whitespace only)"
		}
		level := "note"
		if c.Fails {
			level = "error"
		}
		add(sarifRule{ID: "SURFACE." + c.Kind, ShortDescription: sarifText{ruleMsg}, Help: &sarifText{changeHelp}},
			level, msg, d.Surface.Lockfile, c.LockLine, changeName(c), nil, false)
	}
	for _, f := range d.Findings {
		rule := sarifRule{ID: f.ID, ShortDescription: sarifText{f.rule}}
		if f.ruleFix != "" { // the rule's default: the first finding may carry a per-detail fix (cli#83)
			rule.Help = &sarifText{f.ruleFix}
		}
		props := &sarifProps{Severity: f.Severity}
		if f.OWASP != nil {
			rule.Properties = &sarifOWASP{*f.OWASP}
			props.OWASP = *f.OWASP
		}
		level := severityLevel(f.Severity)
		if f.ID == Loosened { // fails only when the base config names approvers (A5)
			level = "note"
			if d.strict {
				level = "error"
			}
		}
		if f.Suppressed { // GitHub ignores suppressions, so keep the alert quiet (D12, user 2026-11-15)
			level = "note"
		}
		add(rule, level, f.Message, f.Location.File, f.Location.Line, f.Location.Pointer, props, f.Suppressed)
	}
	// A gate that fails on a reason line alone (a view removed from the base lockfile) has no
	// error result, and code scanning would show the run as clean. Keyed on the gate's own exit,
	// not on levels: levels follow severity, so a non-failing HIGH under failOn: critical would
	// hide it and a failing MEDIUM would raise it falsely (cli#80).
	if d.gateExit == 1 && !gateCarried(d) {
		add(sarifRule{ID: gateVerdict, ShortDescription: sarifText{verdictMsg}, Help: &sarifText{verdictHelp}},
			"error", verdictMsg, d.Surface.Lockfile, nil, d.Surface.Lockfile, nil, false)
	}
	var cfgs []sarifConfigOverride
	for _, o := range d.Rules.Overrides {
		if _, ok := byID[o.Rule]; !ok { // every descriptor resolves, even with no result
			byID[o.Rule] = o.rule
		}
		c := sarifConfigOverride{Descriptor: sarifDescriptorRef{o.Rule}, Configuration: sarifReportingCfg{Parameters: o.Params},
			Properties: sarifOverrideProps{Reason: o.Reason, Severity: o.Severity}}
		switch o.Severity {
		case "":
		case "off":
			c.Configuration.Enabled = new(bool)
		default:
			c.Configuration.Level = severityLevel(o.Severity)
		}
		cfgs = append(cfgs, c)
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	rs := make([]sarifRule, 0, len(ids))
	for _, id := range ids {
		rs = append(rs, byID[id])
	}
	b, err := encode.JSON(sarifLog{Schema: sarifSchema, Version: "2.1.0", Runs: []sarifRun{{
		Tool: sarifTool{Driver: sarifDriver{Name: "fastassert", Version: d.Fastassert.Version, Rules: rs}}, Results: results,
		Invocations: []sarifInvocation{{ExecutionSuccessful: d.Summary.Exit < 2, ExitCode: d.Summary.Exit, RuleConfigurationOverrides: cfgs}},
		Properties:  sarifRunProps{RulesRan: d.Rules.Ran}}}})
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
