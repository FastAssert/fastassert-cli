// Package rules loads the rule pack: one YAML file per rule, rules/core/<family>/<rule-id>.yaml,
// embedded in the binary. The pack is not a trust boundary (a repository cannot supply rules),
// so the loader checks shape and consistency, not hostile input. Each family's matcher lives in
// its own package and takes the shared Input.
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	rulefiles "github.com/FastAssert/fastassert-cli/rules"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Severity orders findings; Info never fails a run.
type Severity int

// The severities, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

// String returns the lower-case name.
func (s Severity) String() string {
	if s < Info || s > Critical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity reads a lower-case severity name.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if n == s {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q: use info, low, medium, high or critical", s)
}

// Rule is one rule file.
type Rule struct {
	ID, Family, OWASP, Ref, Message, Fix string
	Severity                             Severity
	Params                               map[string][]string
	// Fixes maps a detail code to a fix line that replaces Fix for findings with that detail
	// (cli#83); only rules in allowedFixes set it.
	Fixes map[string]string
}

// Pack is the loaded rules, keyed by ID.
type Pack map[string]Rule

// Input is what every family's matcher reads. Lock and Config may be nil (no lockfile, no
// fastassert.yaml: defaults); a nil Scope means every role. Base is the base lockfile's names
// (cli#46: roles, files and tool names, all a matcher reads from it), set only
// in CI with --base (nil otherwise, or when the base has none); CI says the run is the CI gate,
// so HEAD's lockfile is not trusted for anything a change could edit to its advantage.
type Input struct {
	Run     *surface.Set
	Lock    *lock.Lock
	Changes []lock.Change
	Config  *config.Config
	Scope   []string
	Base    *lock.Names
	CI      bool
}

// Overrides is the effective config's overrides (cli#117), nil without a config. A family that
// keeps one finding per location applies them before it chooses (report.Override).
func (in Input) Overrides() []config.Override {
	if in.Config == nil {
		return nil
	}
	return in.Config.Overrides
}

// Off is the set of rules an override turns off. A family skips their matches before it
// charges a finding allowance, so a rule turned off cannot crowd out the others' findings.
func (in Input) Off() map[string]bool {
	off := map[string]bool{}
	for _, o := range in.Overrides() {
		if o.Severity == "off" {
			off[o.Rule] = true
		}
	}
	return off
}

// families maps a family directory to the prefix its rule IDs carry.
var families = map[string]string{ //nolint:gosec // G101: rule ID prefixes, not credentials
	"secrets": "MCP01.secrets.",
	"surface": "SURFACE.",
	"schema":  "MCP02.schema.",
	"roles":   "MCP02.roles.",
	"poison":  "MCP03.poison.",
}

// allowedParams lists the params keys a rule may set; a rule not listed takes none.
var allowedParams = map[string][]string{
	"SURFACE.progressive-discovery": {"names", "prefixes", "discoveryVerbs", "discoveryObjects",
		"dispatchVerbs", "dispatchObjects", "dispatchTargets", "dispatchArgs"},
	"MCP02.schema.unconstrained-string":   {"exec", "note", "imageContext"},
	"MCP02.schema.path-unbounded":         {"path", "dirQualifiers", "inDocument"},
	"MCP02.schema.url-unbounded":          {"url"},
	"MCP02.roles.destructive-visible-low": {"names"},
	"MCP03.poison.sensitive-path":         {"paths"},
}

// tokenExempt lists the rules whose params are not name-token lists, with the reason. Every
// other rule's params are matched against what Tokens yields (lower-case letters, split on case,
// separators and digits), so a value outside ^[a-z]+$ could never match and is refused (cli#99).
var tokenExempt = map[string]string{
	"SURFACE.progressive-discovery": "whole tool names, name prefixes and words joined with _",
	"MCP03.poison.sensitive-path":   "case-insensitive substrings of text, such as /.ssh",
}

// isToken reports whether s matches ^[a-z]+$ (the empty value is refused before it is called).
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// allowedFixes lists the rules that may set fixes (cli#83); keys are checked against the
// family's detail codes by the family's tests.
var allowedFixes = map[string]bool{
	"MCP02.schema.not-analyzable":       true,
	"MCP02.schema.path-unbounded":       true, // cli#21: file-name
	"MCP02.schema.unconstrained-string": true,
}

type ruleFile struct {
	ID       string              `yaml:"id"`
	Severity string              `yaml:"severity"`
	OWASP    string              `yaml:"owasp"`
	Ref      string              `yaml:"ref"`
	Message  string              `yaml:"message"`
	Fix      string              `yaml:"fix"`
	Params   map[string][]string `yaml:"params"`
	Fixes    map[string]string   `yaml:"fixes"`
}

// Core loads the embedded core pack.
func Core() (Pack, error) {
	sub, err := fs.Sub(rulefiles.Core, "core")
	if err != nil {
		return nil, err
	}
	return Load(sub)
}

// Load reads a pack laid out as <family>/<rule-id>.yaml, with SCHEMA.md at the root.
func Load(fsys fs.FS) (Pack, error) {
	p := Pack{}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		depth := strings.Count(name, "/")
		switch {
		case name == ".":
			return nil
		case d.IsDir():
			if depth != 0 {
				return fmt.Errorf("rule pack: %s: families are one directory deep", name)
			}
			if _, ok := families[name]; !ok {
				return fmt.Errorf("rule pack: %s: unknown family", name)
			}
			return nil
		case name == "SCHEMA.md":
			return nil
		case depth != 1 || path.Ext(name) != ".yaml":
			return fmt.Errorf("rule pack: %s: only <family>/<rule-id>.yaml files belong here", name)
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		r, err := parseRule(name, data)
		if err != nil {
			return fmt.Errorf("rule pack: %s: %w", name, err)
		}
		p[r.ID] = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

func parseRule(name string, data []byte) (Rule, error) {
	var f ruleFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return Rule{}, err
	}
	family, file := path.Split(name)
	family = strings.TrimSuffix(family, "/")
	if f.ID != strings.TrimSuffix(file, ".yaml") {
		return Rule{}, fmt.Errorf("id %q does not match the file name", f.ID)
	}
	if !strings.HasPrefix(f.ID, families[family]) {
		return Rule{}, fmt.Errorf("id %q does not belong to family %s (%s*)", f.ID, family, families[family])
	}
	sev, err := ParseSeverity(f.Severity)
	if err != nil {
		return Rule{}, err
	}
	for k, v := range map[string]string{"message": f.Message, "fix": f.Fix} {
		if v == "" || strings.ContainsAny(v, "\r\n") {
			return Rule{}, fmt.Errorf("%s must be one non-empty line", k)
		}
	}
	if strings.HasPrefix(f.ID, "MCP") {
		if f.Ref == "" {
			return Rule{}, errors.New("ref is required for MCP rules")
		}
	} else if f.Ref != "" {
		return Rule{}, errors.New("ref must be empty for " + families[family] + "* rules")
	}
	if strings.ContainsAny(f.Ref, "\r\n ") {
		return Rule{}, errors.New("ref must be one line without spaces")
	}
	if len(f.Fixes) > 0 && !allowedFixes[f.ID] {
		return Rule{}, fmt.Errorf("fixes is not allowed on %s", f.ID)
	}
	for k, v := range f.Fixes {
		if k == "" || v == "" || strings.ContainsAny(v, "\r\n") {
			return Rule{}, fmt.Errorf("fixes.%s must be one non-empty line", k)
		}
	}
	allowed := allowedParams[f.ID]
	for k, vs := range f.Params {
		if !slices.Contains(allowed, k) {
			return Rule{}, fmt.Errorf("params.%s is not a parameter of %s", k, f.ID)
		}
		if len(vs) == 0 {
			return Rule{}, fmt.Errorf("params.%s is empty: list at least one value or drop the key", k)
		}
		for _, v := range vs {
			if v == "" {
				return Rule{}, errors.New("params." + k + " has an empty value")
			}
			if _, exempt := tokenExempt[f.ID]; !exempt && !isToken(v) {
				return Rule{}, fmt.Errorf("params.%s: %q is not a name token (lower-case a-z only)", k, v)
			}
		}
	}
	return Rule{ID: f.ID, Family: family, OWASP: f.OWASP, Ref: f.Ref, Message: f.Message, Fix: f.Fix, Severity: sev, Params: f.Params, Fixes: f.Fixes}, nil
}

// LineOr is the line find gives in the lockfile, else the role's line, else 0 (no lockfile).
func LineOr(l *lock.Lock, role string, find func(*lock.Lock) int) int {
	if l == nil {
		return 0
	}
	if n := find(l); n > 0 {
		return n
	}
	return l.RoleLine(role)
}

// Scoped is role, or role@view when the view is not the default.
func Scoped(role, view string) string {
	if view == "" || view == "default" {
		return role
	}
	return role + "@" + view
}
