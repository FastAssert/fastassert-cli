package config

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Config is a validated fastassert.yaml with defaults applied.
type Config struct {
	SchemaVersion int
	Server, Start string
	Discovery     string
	Env           []string
	Roles         []string
	IgnoreTools   []string
	VolatileTools []string
	Approvers     []string
	// SensitiveEnv lists the names in Env and CI.RoleEnv that look sensitive (C4), sorted and
	// without duplicates. The probe refuses them unless --allow-sensitive-env is given.
	SensitiveEnv []string
	// Views are declared when len(Views) > 0; rules that ask whether the config declares views
	// (R15) must use that test.
	Views        map[string][]string
	CI           CI
	Suppressions []Suppression
	// Overrides tune built-in rules (cli#117, B25), in file order; nil when there are none.
	Overrides []Override
}

// CI holds the base-read gate settings.
type CI struct {
	FailOn          string
	Paths           []string
	RequireVerified bool
	Build, SARIF    string
	RoleEnv         map[string]map[string]string
}

// Suppression is one reviewed exception. Expires is midnight UTC.
type Suppression struct {
	Rule, Location, Reason string
	Expires                time.Time
}

// maxExpiryDays is how far ahead a suppression may expire.
const maxExpiryDays = 180

var (
	envNameRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	approverRE = regexp.MustCompile(`^[A-Za-z0-9](-?[A-Za-z0-9]){0,38}$`)
	ruleRE     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	sensitive  = []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL", "AUTH"}
)

// defaultConfig is what an absent file or an absent key means. Compare uses it for a nil side.
func defaultConfig() *Config {
	return &Config{SchemaVersion: 1, CI: CI{FailOn: "high", Paths: []string{"."}, SARIF: "auto"}}
}

// Parse decodes and validates data. now is injected (a zero value is an error); suppression
// dates are judged against its UTC date. Only the first validation error is returned.
func Parse(data []byte, now time.Time) (*Config, error) {
	if now.IsZero() {
		return nil, errors.New("config.Parse: the clock must be set")
	}
	raw, err := decode(data)
	if err != nil {
		return nil, err
	}
	v := &validator{roles: raw.Roles}
	c := &Config{}
	if err := v.validate(raw, c, now); err != nil {
		return nil, err
	}
	return c, nil
}

type validator struct {
	roles []string // declared roles; nil when absent
	sens  map[string]bool
}

func bad(path, format string, a ...any) error {
	return &Error{Path: path, Msg: fmt.Sprintf(format, a...)}
}

// quote prints a config string safely: controls become '?', long values are cut (G6).
func quote(s string) string { return strconv.Quote(clip(s)) }

// text checks one string. multiline allows \n and \t (block scalars); \r is never allowed.
func text(p, s string, multiline bool) error {
	if !utf8.ValidString(s) {
		return bad(p, "is not valid UTF-8: %s", quote(s))
	}
	for _, r := range s {
		if multiline && (r == '\n' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return bad(p, "contains a control or invisible character: %s", quote(s))
		}
	}
	return nil
}

func idx(p string, i int) string { return p + "[" + strconv.Itoa(i) + "]" }

func relPath(p, s string, allowDot bool) error {
	if err := text(p, s, false); err != nil {
		return err
	}
	if s == "." && allowDot {
		return nil
	}
	ok := s != "" && s != "." && !strings.HasPrefix(s, "/") && !strings.Contains(s, `\`) && path.Clean(s) == s
	if ok {
		for _, el := range strings.Split(s, "/") {
			if el == ".." {
				ok = false
			}
		}
	}
	if !ok {
		return bad(p, "must be a clean relative path with / separators, no .. and no backslash: %s", quote(s))
	}
	return nil
}

// list checks every item with check and refuses duplicates (folded when fold is set).
func list(p string, items []string, fold bool, check func(p, s string) error) error {
	seen := map[string]bool{}
	for i, s := range items {
		ip := idx(p, i)
		if err := check(ip, s); err != nil {
			return err
		}
		k := s
		if fold {
			k = strings.ToLower(s)
		}
		if seen[k] {
			return bad(ip, "duplicate entry %s", quote(s))
		}
		seen[k] = true
	}
	return nil
}

func nonEmpty(p, s string) error {
	if err := text(p, s, false); err != nil {
		return err
	}
	if s == "" {
		return bad(p, "must not be empty")
	}
	return nil
}

func id(p, s string) error {
	if err := text(p, s, false); err != nil {
		return err
	}
	if !surface.ValidID(s) {
		return bad(p, "must be 1 to 64 characters of letters, digits, _ or -: %s", quote(s))
	}
	return nil
}

func oneOf(p, s string, allowed ...string) error {
	if !slices.Contains(allowed, s) {
		return bad(p, "must be one of %s, got %s", strings.Join(allowed, ", "), quote(s))
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// roleKey checks a views / roleEnv key against ValidID and, when roles are declared, the list.
func (v *validator) roleKey(p, role string) error {
	if err := id(p, role); err != nil {
		return err
	}
	if v.roles != nil && !slices.Contains(v.roles, role) {
		return bad(p, "role %s is not in roles", quote(role))
	}
	return nil
}

func (v *validator) envName(p, s string) error {
	if err := text(p, s, false); err != nil {
		return err
	}
	if !envNameRE.MatchString(s) {
		return bad(p, "must be a variable name ([A-Za-z_][A-Za-z0-9_]*): %s", quote(s))
	}
	u := strings.ToUpper(s)
	for _, w := range sensitive {
		if strings.Contains(u, w) {
			v.sens[s] = true
			break
		}
	}
	return nil
}

func (v *validator) validate(raw *config, c *Config, now time.Time) error {
	v.sens = map[string]bool{}
	if raw.SchemaVersion != "1" { // source text: 1.9, 0x1 and 01 are not 1
		return bad("schemaVersion", "is required and must be 1, got %s", quote(raw.SchemaVersion))
	}
	c.SchemaVersion = 1
	if raw.Server != "" {
		if err := relPath("server", raw.Server, false); err != nil {
			return err
		}
	}
	c.Server = raw.Server
	if err := text("start", raw.Start, true); err != nil {
		return err
	}
	c.Start = raw.Start
	if err := list("env", raw.Env, false, v.envName); err != nil {
		return err
	}
	c.Env = raw.Env
	if err := list("roles", raw.Roles, true, id); err != nil {
		return err
	}
	c.Roles = raw.Roles
	seenViews := map[string]bool{}
	for _, role := range sortedKeys(raw.Views) {
		if err := text("views", role, false); err != nil { // before the key joins a path
			return err
		}
		if f := strings.ToLower(role); seenViews[f] {
			return bad("views", "duplicate role %s (roles are case-insensitive)", quote(role))
		} else {
			seenViews[f] = true
		}
		p := "views." + role
		if err := v.roleKey(p, role); err != nil {
			return err
		}
		if len(raw.Views[role]) == 0 {
			return bad(p, "list at least one view, or remove the role")
		}
		if err := list(p, raw.Views[role], true, id); err != nil {
			return err
		}
	}
	if len(raw.Views) > 0 { // views: {} means no views, the same as absent
		c.Views = raw.Views
	}
	if raw.Discovery != "" {
		if err := oneOf("discovery", raw.Discovery, "views", "all-enabled"); err != nil {
			return err
		}
	}
	c.Discovery = raw.Discovery
	if err := list("ignoreTools", raw.IgnoreTools, false, nonEmpty); err != nil {
		return err
	}
	c.IgnoreTools = raw.IgnoreTools
	if err := list("volatileTools", raw.VolatileTools, false, nonEmpty); err != nil {
		return err
	}
	c.VolatileTools = raw.VolatileTools
	if err := list("approvers", raw.Approvers, true, approver); err != nil {
		return err
	}
	c.Approvers = raw.Approvers
	if err := v.validateCI(&raw.CI, &c.CI); err != nil {
		return err
	}
	if err := v.validateSuppressions(raw.Suppressions, c, now); err != nil {
		return err
	}
	if err := validateOverrides(raw.Overrides, c); err != nil {
		return err
	}
	c.SensitiveEnv = sortedKeys(v.sens)
	if len(c.SensitiveEnv) == 0 {
		c.SensitiveEnv = nil
	}
	return nil
}

func approver(p, s string) error {
	if err := text(p, s, false); err != nil {
		return err
	}
	if strings.Contains(s, "/") {
		return bad(p, "team approvers are not supported yet; list user logins only: %s", quote(s))
	}
	if len(s) > 39 || !approverRE.MatchString(s) {
		return bad(p, "must be a GitHub login: %s", quote(s))
	}
	return nil
}

func (v *validator) validateCI(raw *ciConfig, c *CI) error {
	c.FailOn = raw.FailOn
	if c.FailOn == "" {
		c.FailOn = "high"
	}
	if err := oneOf("ci.failOn", c.FailOn, "info", "low", "medium", "high", "critical"); err != nil {
		return err
	}
	c.Paths = raw.Paths
	if len(c.Paths) == 0 {
		c.Paths = []string{"."}
	}
	if err := list("ci.paths", c.Paths, false, func(p, s string) error { return relPath(p, s, true) }); err != nil {
		return err
	}
	c.RequireVerified = raw.RequireVerified
	if err := text("ci.build", raw.Build, true); err != nil {
		return err
	}
	c.Build = raw.Build
	c.SARIF = raw.SARIF
	if c.SARIF == "" {
		c.SARIF = "auto"
	}
	if err := oneOf("ci.sarif", c.SARIF, "auto", "always", "never"); err != nil {
		return err
	}
	seenEnv := map[string]bool{}
	for _, role := range sortedKeys(raw.RoleEnv) {
		if err := text("ci.roleEnv", role, false); err != nil {
			return err
		}
		if f := strings.ToLower(role); seenEnv[f] {
			return bad("ci.roleEnv", "duplicate role %s (roles are case-insensitive)", quote(role))
		} else {
			seenEnv[f] = true
		}
		p := "ci.roleEnv." + role
		if err := v.roleKey(p, role); err != nil {
			return err
		}
		for _, name := range sortedKeys(raw.RoleEnv[role]) {
			if err := text(p, name, false); err != nil {
				return err
			}
			np := p + "." + name
			if err := v.envName(np, name); err != nil {
				return err
			}
			// The value is checked but never quoted: it may be a secret.
			if err := text(np, raw.RoleEnv[role][name], false); err != nil {
				return bad(np, "value contains an invalid or invisible character")
			}
		}
	}
	c.RoleEnv = raw.RoleEnv
	return nil
}

func (v *validator) validateSuppressions(raw []suppression, c *Config, now time.Time) error {
	today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	limit := today.AddDate(0, 0, maxExpiryDays)
	seen := map[string]bool{}
	for i, s := range raw {
		p := idx("suppressions", i)
		if err := text(p+".rule", s.Rule, false); err != nil {
			return err
		}
		if !ruleRE.MatchString(s.Rule) {
			return bad(p+".rule", "must be a rule ID of letters, digits, . _ - only: %s", quote(s.Rule))
		}
		if unsuppressible(s.Rule) {
			return bad(p+".rule", "%s cannot be suppressed", quote(s.Rule))
		}
		if err := v.location(p+".location", s.Location); err != nil {
			return err
		}
		if err := text(p+".reason", s.Reason, true); err != nil {
			return err
		}
		if strings.TrimSpace(s.Reason) == "" {
			return bad(p+".reason", "is required: say why this is safe")
		}
		exp, err := expiry(p+".expires", s.Expires, limit)
		if err != nil {
			return err
		}
		k := s.Rule + " " + s.Location
		if seen[k] {
			return bad(p, "duplicate suppression %s", quote(k))
		}
		seen[k] = true
		c.Suppressions = append(c.Suppressions, Suppression{Rule: s.Rule, Location: s.Location, Reason: s.Reason, Expires: exp})
	}
	return nil
}

// unsuppressible lists the rules a suppression may not name. Two groups: R6a's, which fail
// whatever failOn says (GATE.*, SURFACE.cross-check-*, SURFACE.discovery-introduced), so a
// suppression would bypass the gate; and SURFACE.pagination-unbounded (cli#19), which stays
// subject to failOn but means the lock is incomplete, a fix that belongs in the server (and its
// pointer, role#/kind, is not a location a suppression can write); and MCP02.roles.role-removed
// (cli#55), whose exit the gate sets, so a suppression could only hide its one line (and its
// pointer, a bare role, is not a location a suppression can write either).
func unsuppressible(rule string) bool {
	return strings.HasPrefix(rule, "GATE.") || strings.HasPrefix(rule, "SURFACE.cross-check-") ||
		rule == "SURFACE.discovery-introduced" || rule == "SURFACE.pagination-unbounded" ||
		rule == "MCP02.roles.role-removed"
}

// Suppressible reports whether a suppression may name rule: every rule but those unsuppressible
// lists. The text output asks it before hinting that --all prints a location to suppress.
func Suppressible(rule string) bool { return !unsuppressible(rule) }

func expiry(p, s string, limit time.Time) (time.Time, error) {
	t, err := time.Parse("2006-01-02", s)
	if err != nil || len(s) != len("2006-01-02") {
		return time.Time{}, bad(p, "is required and must be a plain date YYYY-MM-DD, got %s", quote(s))
	}
	if t.After(limit) {
		return time.Time{}, bad(p, "%s is more than %d days ahead; the latest allowed is %s", quote(s), maxExpiryDays, limit.Format("2006-01-02"))
	}
	return t, nil
}

// location checks role[@view]/tool[#pointer] (v0.1 locations are tool-keyed).
func (v *validator) location(p, s string) error {
	if err := text(p, s, false); err != nil {
		return err
	}
	if strings.TrimSpace(s) != s {
		return bad(p, "must not start or end with whitespace: %s", quote(s))
	}
	head, rest, ok := strings.Cut(s, "/")
	if !ok {
		return bad(p, "must look like role/tool or role@view/tool, got %s", quote(s))
	}
	role, view, hasView := strings.Cut(head, "@")
	if err := v.roleKey(p, role); err != nil {
		return err
	}
	if hasView {
		if view == "default" {
			return bad(p, "write role/tool, not role@default/tool: %s", quote(s))
		}
		if err := id(p, view); err != nil {
			return err
		}
	}
	tool, ptr, hasPtr := strings.Cut(rest, "#")
	if tool == "" {
		return bad(p, "the tool name is empty: %s", quote(s))
	}
	if hasPtr && ptr == "" {
		return bad(p, "drop the trailing #: %s", quote(s))
	}
	if hasPtr && !strings.HasPrefix(ptr, "/") {
		return bad(p, "a JSON pointer must start with /: %s", quote(s))
	}
	return nil
}
