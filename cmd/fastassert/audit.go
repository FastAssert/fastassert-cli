package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/gitread"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/rules/poisonrule"
	"github.com/FastAssert/fastassert-cli/internal/rules/rolesrule"
	"github.com/FastAssert/fastassert-cli/internal/rules/schemarule"
	"github.com/FastAssert/fastassert-cli/internal/rules/surfacerule"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// newGitReader returns the git reader for workdir (A4); tests replace it with one that reads
// their bare repository.
var newGitReader = func(workdir string) *gitread.Reader { return &gitread.Reader{Dir: workdir} }

// isTerminal reports whether w is a terminal (a character device); tests replace it.
var isTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// useColor reports whether the text output is coloured (cli#102 D2, amended by cli#109 D1):
// never in json and sarif or with --color never; always with --color always; in auto mode by
// colorAuto on stdout, where the --ci flag plays no part.
func useColor(fl *auditFlags, stdout io.Writer, getenv func(string) string) bool {
	if fl.format != "text" {
		return false
	}
	switch fl.color {
	case "never":
		return false
	case "always":
		return true
	}
	return colorAuto(stdout, getenv)
}

// auditStderr is the stderr of an audit run once --color is read (cli#109 D3): never unmarks
// it, always marks it, auto keeps run's choice (D1). json and sarif keep stderr plain whatever
// the mode (B17, B19); a --format outside the three is not one of them, so its error follows
// the mode. Call it only after --color is validated.
func auditStderr(fl *auditFlags, stderr io.Writer) io.Writer {
	if fl.format == "json" || fl.format == "sarif" {
		return plainStderr(stderr)
	}
	switch fl.color {
	case "never":
		return plainStderr(stderr)
	case "always":
		return paintStderr(stderr)
	}
	return stderr
}

// auditFlags are audit's parsed flags (A1).
type auditFlags struct {
	ci, init, surfaceOnly, all bool
	base                       string
	hasBase                    bool
	format                     string   // text, json or sarif
	color                      string   // auto, always or never
	scope                      []string // nil, or the one --role
	role                       *string  // --role as given, before it is checked
}

// auditInputs is what one mode gathers for the gate (A3): the effective config, the lockfile
// judged (head) and its state, what the base holds, and the working-tree lockfile bytes that
// the write path updates.
type auditInputs struct {
	cfg         *config.Config
	raw         []byte
	head        *lock.Lock
	state       lock.LockState
	baseHasLock bool
	baseRoles   []string
	// Set only in CI with --base: the differences between the base and HEAD configs, and
	// whether the base config names approvers (strict mode, A7).
	cfgChanges []config.Change
	strict     bool
	baseLock   *lock.Names // the base lockfile's names, when it is readable and parses (cli#46)
	baseSHA    string      // the resolved base commit, in CI with --base (cli#84)
	baseNewer  bool        // the base lockfile was written by a newer fastassert (cli#86)
}

// newAuditFlags returns audit's flag set and the flags it fills; the parser and the help both
// use it, so the help lists exactly the flags audit accepts (cli#105, D3). Text in backticks is
// the value's name in the help.
func newAuditFlags() (*flag.FlagSet, *auditFlags) {
	fl := &auditFlags{}
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the flag package prints names raw; errors are printed escaped
	fs.BoolVar(&fl.ci, "ci", false, "run as the CI gate (also when CI is set); the gate needs --base")
	fs.BoolVar(&fl.init, "init", false, "in CI, accept a missing lockfile when neither HEAD nor the base commit has one")
	fs.BoolVar(&fl.surfaceOnly, "surface-only", false, "compare the surface only; run no rules")
	fs.BoolVar(&fl.all, "all", false, "text format: list every change and finding, INFO and suppressed ones too, with each finding's pointer")
	fs.Func("base", "judge the change against commit `rev` (CI only; HEAD^1 on a pull request)", func(s string) error {
		fl.base, fl.hasBase = s, true
		return nil
	})
	fs.StringVar(&fl.format, "format", "text", "the output `format`: text, json or sarif")
	fs.StringVar(&fl.format, "f", "text", "short for --format")
	fs.StringVar(&fl.color, "color", "auto", "the `mode` of colour in the text format and messages: auto (on a terminal or in a CI log that shows colour), always or never")
	fs.Func("role", "audit one `role` only: the test helper's check, never the gate", func(s string) error {
		fl.role = &s
		return nil
	})
	return fs, fl
}

// parseAuditFlags parses args. On failure (or --help) it prints and returns nil and the exit
// code.
func parseAuditFlags(args []string, stdout, stderr io.Writer, getenv func(string) string) (*auditFlags, int) {
	fs, fl := newAuditFlags()
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeHelp(stdout, "audit", fs, helpBold(stdout, getenv))
			return nil, 0
		}
		return nil, parseFailure(stderr, "audit", fs, args, err)
	}
	if fl.format == "json" || fl.format == "sarif" {
		stderr = plainStderr(stderr) // B21: the labels stay plain in json and sarif, a bad --color included
	}
	if fl.color != "auto" && fl.color != "always" && fl.color != "never" {
		return nil, usageError(stderr, "audit", "", "--color %q is not one of auto, always, never", cutEcho(fl.color))
	}
	stderr = auditStderr(fl, stderr) // D3: --color governs the labels from here on
	if fl.format != "text" && fl.format != "json" && fl.format != "sarif" {
		return nil, usageError(stderr, "audit", "", "--format %q is not one of text, json, sarif", cutEcho(fl.format))
	}
	if fs.NArg() > 0 {
		return nil, usageError(stderr, "audit", "", "unexpected argument %q", cutEcho(fs.Arg(0)))
	}
	if fl.role != nil {
		if !surface.ValidID(*fl.role) {
			return nil, usageError(stderr, "audit", "", "--role %q is not a role name: 1 to 64 characters from A-Z, a-z, 0-9, _ and -", cutEcho(*fl.role))
		}
		fl.scope = []string{*fl.role}
	}
	return fl, 0
}

// checkBase validates a --base value before git sees it (A1, R17): it must be non-empty, must
// not start with "-" (git would read it as an option), and may not be all zeros (the null
// revision of a new branch). It prints and returns the exit code, 0 when it is usable; cmd is
// the command whose help a usage error points at.
func checkBase(cmd, base string, stderr io.Writer) int {
	switch {
	case base == "" || strings.HasPrefix(base, "-"):
		return usageError(stderr, cmd, "", "--base %q is not a revision", cutEcho(base))
	case strings.Trim(base, "0") == "":
		say(stderr, "--base %q is all zeros: there is no base commit to judge against", cutEcho(base))
		return 4
	}
	return 0
}

// runAudit implements `fastassert audit` (A1–A9); plain `fastassert` prints help (B21). It
// gathers the inputs for its mode, compares the run with the lockfile, and lets lock.Gate decide the
// status and exit code; locally a write-first verdict writes the roles the lockfile lacks.
func runAudit(args []string, stdout, stderr io.Writer, getwd func() (string, error), getenv func(string) string) int {
	fl, code := parseAuditFlags(args, stdout, stderr, getenv)
	if fl == nil {
		return code
	}
	stderr = auditStderr(fl, stderr) // the same stderr parseAuditFlags printed to (D3)
	ci := fl.ci || IsCI(getenv)
	if fl.hasBase {
		if !ci {
			say(stderr, "--base is read only in CI")
			hintf(stderr, "add --ci")
			return 2
		}
		if code := checkBase("audit", fl.base, stderr); code != 0 {
			return code
		}
	} else if ci && fl.scope == nil {
		say(stderr, "the CI gate needs --base <rev>, the commit the change is judged against")
		hintf(stderr, "fastassert audit --ci --base HEAD^1")
		return 2
	}
	if fl.init && !ci {
		say(stderr, "--init is read only in CI")
		hintf(stderr, "add --ci")
		return 2
	}
	if fl.init && !fl.hasBase { // R19: only the base can show it has no lockfile
		return usageError(stderr, "audit", "", "--init needs --base <rev>: init is accepted only when the base has no lockfile")
	}

	workdir, err := getwd()
	if err != nil {
		return fail(stderr, 3, err)
	}
	var in *auditInputs
	if fl.hasBase {
		in, code = commitInputs(workdir, fl.base, stderr)
	} else {
		in, code = workTreeInputs(workdir, stderr)
	}
	if in == nil {
		return code
	}
	set, code := readRun(workdir, "first", stderr)
	if set == nil {
		return code
	}

	changes := lock.Diff(in.head, set, lock.DiffOptions{Scope: fl.scope, TolerateMissingViews: !ci && fl.scope != nil})
	var volatile []string
	if in.cfg != nil {
		volatile = in.cfg.VolatileTools // ignoreTools is never passed (R28)
	}
	gate := lock.GateInput{
		CI: ci, Lock: in.state, BaseHasLock: in.baseHasLock, Init: fl.init, Changes: changes,
		Scope: fl.scope, BaseRoles: in.baseRoles, VolatileTools: volatile, BaseNewer: in.baseNewer,
	}
	res := lock.Gate(gate)
	// Rules run only on a config the change cannot have edited: the working tree's locally, the
	// base's in CI with --base. The helper's calls (--surface-only, CI without --base) run none.
	// They run before the base is judged, so a role removal the roles family reports is printed
	// once, as its finding (cli#55).
	runRules := !fl.surfaceOnly && (!ci || fl.hasBase)
	var fs []report.Finding
	failOn := rules.High
	noOrder := false
	if runRules {
		if fs, failOn, noOrder, code = checkRules(set, in, changes, fl.scope, ci, stderr); code != 0 {
			return code
		}
	}
	var raised raisedBy
	if fl.hasBase {
		pre := res.Exit
		var why raisedBy
		res, why = judgeAgainstBase(res, in, fl.scope, reportedRemovals(fs, fl.format == "text" && !fl.all))
		raised = verdictRaise(pre, why)
	}
	writes := !ci && res.Status == lock.StatusWriteFirst // CI never writes (nor does Gate say so there)
	// The exit is known before anything prints (the verdict line states it); 0 after a write.
	exit := res.Exit
	if exit == 0 {
		exit = report.Exit(fs, failOn)
	}
	// In json and sarif the document alone goes on stdout; what text prints, less its findings
	// block, goes to stderr, never coloured and never --all (cli#72, cli#102 S1). Each stream's
	// Printer has its own Spacer: one blank line between sections (cli#109).
	text := fl.format == "text"
	p := report.Printer{W: stdout, Color: useColor(fl, stdout, getenv), Spacer: &report.Spacer{}}
	if !text {
		p = report.Printer{W: stderr, Spacer: &report.Spacer{}}
	}
	all := text && fl.all
	helper := fl.surfaceOnly && !fl.hasBase
	failingChanges := len(namedOf(res.Named, true))
	failing := report.Failing(fs, failOn)
	header := auditHeader(res, fl, in, set, runRules)
	if writes {
		// The verdict prints only once the write has succeeded, followed by its summary.
		var summary bytes.Buffer
		if code := writeFirst(workdir, in, set, changes, fl, &summary, stderr); code != 0 {
			return code
		}
		printVerdict(p, res, changes, true, nil, header, exit, failingChanges, failing, failOn, runRules, raised, all, helper)
		p.Section()
		p.Block(summary.Bytes()) // acceptRun's lines, each already redacted and encoded
	} else {
		printVerdict(p, res, changes, false, in.cfgChanges, header, exit, failingChanges, failing, failOn, runRules, raised, all, helper)
		p.Section() // the rules notes
		switch {
		case ci && fl.surfaceOnly && fl.hasBase:
			p.Line("", report.Plain, msgRulesSurfaceOnly) // a CI gate with --base that skips the rules says so
		case !fl.surfaceOnly && !runRules:
			p.Line("", report.Plain, msgRulesNotRun)
		}
		if noOrder && ci {
			p.Line("", report.Plain, msgRolesNoOrder)
		}
	}
	if text {
		report.WriteTextTo(p, fs, failOn, all)
	}
	// The changes that do not fail come last (D1); in json and sarif, after the rules notes.
	report.WriteChanges(p, changes, namedOf(res.Named, false), false, all)
	if text {
		return exit
	}
	reason := ""
	switch {
	case fl.surfaceOnly:
		reason = msgRulesSurfaceOnly
	case !runRules:
		reason = msgRulesNotRun
	}
	if !runRules {
		if f, err := effectiveFailOn(in.cfg); err == nil { // never an exit: no rule ran (A9)
			failOn = f
		}
	}
	var loosened []config.Change
	for _, c := range in.cfgChanges {
		if c.Loosens {
			loosened = append(loosened, c)
		}
	}
	var ovs []config.Override
	var pack rules.Pack
	if runRules && in.cfg != nil && len(in.cfg.Overrides) > 0 {
		var err error
		if pack, err = rules.Core(); err != nil {
			return fail(stderr, 3, err)
		}
		ovs = in.cfg.Overrides
	}
	d := report.NewDoc(report.DocInput{
		Version: version, Now: now(), Method: string(set.Method), Gate: res, Wrote: writes,
		Changes: changes, Failing: lock.FailingChanges(gate), Loosened: loosened, Strict: in.strict,
		RulesRan: runRules, RulesReason: reason, RolesSkipped: noOrder && ci, FailOn: failOn, Findings: fs, Exit: exit,
		Overrides: ovs, Pack: pack,
	})
	write := report.WriteJSON
	if fl.format == "sarif" {
		write = report.WriteSARIF
	}
	if err := write(stdout, d); err != nil {
		return fail(stderr, 3, err)
	}
	return exit
}

// msgRulesNotRun says why CI without --base printed no findings; msgRulesSurfaceOnly why a CI
// gate with --base did. The helper's calls (no --base) print neither.
const (
	msgRulesNotRun      = "rules: not run (CI without --base)"
	msgRulesSurfaceOnly = "rules: not run (--surface-only)"
)

// msgRolesNoOrder says why a CI gate printed no roles tool findings: HEAD's lockfile order is not
// trusted there, and the base declares none (cli#55, C6).
const msgRolesNoOrder = "roles rules skipped: no role order in the base (declare roles: in fastassert.yaml)"

// checkRules runs the rule families on the run against the lockfile judged and applies the
// effective config (ignoreTools, suppressions as of today in UTC). It returns the findings,
// sorted, failOn, and whether the roles tool rules were skipped for want of a role order. A pack
// that does not load is a broken binary: exit 3.
func checkRules(set *surface.Set, in *auditInputs, changes []lock.Change, scope []string, ci bool, stderr io.Writer) ([]report.Finding, rules.Severity, bool, int) {
	failOn, err := effectiveFailOn(in.cfg)
	if err != nil {
		return nil, 0, false, fail(stderr, 3, err)
	}
	pack, err := rules.Core()
	if err != nil {
		return nil, 0, false, fail(stderr, 3, err)
	}
	input := rules.Input{Run: set, Lock: in.head, Changes: changes, Config: in.cfg, Scope: scope, Base: in.baseLock, CI: ci}
	pack = rules.WithOverrides(pack, input.Overrides())
	var fs []report.Finding
	for _, check := range []func(rules.Input, rules.Pack) ([]report.Finding, error){surfacerule.Check, schemarule.Check, rolesrule.Check, poisonrule.Check} {
		ffs, err := check(input, pack)
		if err != nil {
			return nil, 0, false, fail(stderr, 3, err)
		}
		fs = append(fs, ffs...)
	}
	today := now().UTC().Truncate(24 * time.Hour)
	fs = report.Apply(fs, in.cfg, today)
	if in.cfg != nil {
		for _, x := range in.cfg.Suppressions {
			if today.After(x.Expires) {
				notef(stderr, "the suppression of %s at %q expired on %s and no longer applies", x.Rule, x.Location, x.Expires.Format(time.DateOnly))
			}
		}
	}
	report.Sort(fs)
	return fs, failOn, rolesrule.NoOrder(input), 0
}

// effectiveFailOn is the config's ci.failOn, high with no config. Config validation rejects a
// value that does not parse at load (A9).
func effectiveFailOn(cfg *config.Config) (rules.Severity, error) {
	if cfg == nil {
		return rules.High, nil
	}
	return rules.ParseSeverity(cfg.CI.FailOn)
}

// reportedRemovals is the roles whose removal the findings report, so judgeAgainstBase leaves
// out their reason lines (role-removed cannot be suppressed, so each one prints). When capped
// (text without --all) the output cuts each (severity section, rule) group above
// report.MaxPerRule, so then none count and every reason prints; json, sarif and --all show every
// finding (A10). All role-removed findings sit in one such group: the rule is HIGH, cannot be
// suppressed, and has no tool, so neither a suppression nor ignoreTools moves one to another
// section (TestAuditTwentyRolesRemoved and TestAuditManyRolesRemoved pin the 20/21 boundary).
func reportedRemovals(fs []report.Finding, capped bool) map[string]bool {
	out := map[string]bool{}
	for _, f := range fs {
		if f.ID == rolesrule.RoleRemoved {
			out[f.Location.Pointer] = true
		}
	}
	if capped && len(out) > report.MaxPerRule {
		return nil
	}
	return out
}

// msgNeedsApproval is the reason a loosening fails the gate in strict mode (A7).
const msgNeedsApproval = "loosening needs approval; approvals arrive with the Action (v0.1.x); until then change the base config first"

// msgBaseUnreadable notes that removals could not be checked against an unreadable base.
const msgBaseUnreadable = "base fastassert.lock is unreadable; role and view removal were not checked"

// judgeAgainstBase raises a verdict judged against --base (A5, A7). Every role, and every view
// of a role still present, of a readable base lockfile that HEAD's lockfile lacks is a reason
// (G6), limited to the roles in scope when there is one; in strict mode (the base config names
// approvers) any config loosening is one. Either turns an exit 0 into 1, status changed; an
// exit of 1, 2 or 4 is never lowered and keeps its status. A removed role in reported still
// raises the exit, but its reason line is left out: its MCP02.roles.role-removed finding is the
// line that reports it. A base lockfile that exists but is unreadable adds a reason saying
// removals were not checked, without changing the exit. Every line it adds is a note (addNote),
// and raisedBy says which checks fail the gate, whatever the exit was before.
func judgeAgainstBase(res lock.GateResult, in *auditInputs, scope []string, reported map[string]bool) (lock.GateResult, raisedBy) {
	var extra []string
	var why raisedBy
	if in.head != nil && in.baseLock != nil {
		var n int
		extra, n = removedFromBase(in.baseLock, in.head, scope, reported)
		why.removed = n > 0
	}
	if in.strict && slices.ContainsFunc(in.cfgChanges, func(c config.Change) bool { return c.Loosens }) {
		extra = append(extra, msgNeedsApproval)
		why.loosening = true
	}
	raise := why.removed || why.loosening
	note := in.baseHasLock && in.baseLock == nil
	if !raise && !note {
		return res, why
	}
	res.Reasons, res.Notes = slices.Clone(res.Reasons), slices.Clone(res.Notes)
	for _, s := range extra {
		addNote(&res, s)
	}
	if raise && res.Exit == 0 {
		res.Exit, res.Status = 1, lock.StatusChanged
	}
	if note {
		addNote(&res, msgBaseUnreadable)
	}
	return res, why
}

// addNote appends s to the verdict's Reasons and Notes together: a line that names no change.
func addNote(res *lock.GateResult, s string) {
	res.Reasons = append(res.Reasons, s)
	res.Notes = append(res.Notes, s)
}

// verdictRaise is what the verdict line names of why: all of it when judgeAgainstBase raised the
// exit from 0 (pre, the exit before it), else nothing, since the exit already failed for its own
// reason (cli#102, item 19).
func verdictRaise(pre int, why raisedBy) raisedBy {
	if pre != 0 {
		return raisedBy{}
	}
	return why
}

// raisedBy says which checks of judgeAgainstBase fail the gate: a removal from the base, a
// strict-mode loosening, or both. The verdict line names them when they raised the exit (cli#102).
type raisedBy struct{ removed, loosening bool }

// removedFromBase lists, in the base lockfile's order, each role in scope (nil: every role) of
// base that head lacks, unless reported holds it, and each (role, view) of base whose role head
// keeps but whose view it lacks (G6). n counts every removal, listed or not.
func removedFromBase(base *lock.Names, head *lock.Lock, scope []string, reported map[string]bool) (out []string, n int) {
	inScope := func(r string) bool { return scope == nil || slices.Contains(scope, r) }
	for _, r := range lock.RemovedRoles(base, head, scope) {
		n++
		if !reported[r] {
			out = append(out, fmt.Sprintf("role %q is in the base fastassert.lock and was removed", r))
		}
	}
	for _, f := range base.Files {
		if !inScope(f.Role) || !slices.Contains(head.Roles, f.Role) {
			continue
		}
		kept := slices.ContainsFunc(head.Files, func(h *surface.File) bool { return h.Role == f.Role && h.View == f.View })
		if !kept {
			out = append(out, fmt.Sprintf("view %q of role %q is in the base fastassert.lock and was removed", f.View, f.Role))
			n++
		}
	}
	return out, n
}

// auditHeader is what follows the status line (cli#84): what was audited, and a config claim
// the audit did not verify. The status line itself is unchanged, since cli#72's stderr
// contract pins it. Nothing was audited when the gate refused (exit 2 or more). Roles and
// tools are counted over the files in scope, as Diff and checkRules see them; a tool is a
// distinct name per (role, view). The version is the plain one, so goldens do not vary.
func auditHeader(res lock.GateResult, fl *auditFlags, in *auditInputs, set *surface.Set, rulesRan bool) []string {
	// The helper's calls (--surface-only, never with --base) put audit's output in their
	// message: unchanged. The CI gate with --base --surface-only still says what it audited.
	if res.Exit >= 2 || (fl.surfaceOnly && !fl.hasBase) {
		return nil
	}
	roles := map[string]bool{}
	tools := 0
	for _, f := range set.Files {
		if fl.scope != nil && !slices.Contains(fl.scope, f.Role) {
			continue
		}
		roles[f.Role] = true
		tools += len(f.Tools) // Decode rejects duplicate names per (role, view)
	}
	source := "working tree"
	if fl.hasBase {
		source = "base " + in.baseSHA[:min(12, len(in.baseSHA))]
	}
	h := []string{fmt.Sprintf("audited: %s, %s, %s, fastassert %s", source, plural(len(roles), "role"), plural(tools, "tool"), version)}
	if in.cfg != nil && in.cfg.Discovery == "all-enabled" {
		h = append(h, "discovery: all-enabled (declared by config, not verified)")
	}
	if rulesRan && in.cfg != nil {
		for _, o := range in.cfg.Overrides {
			h = append(h, overrideLine(o))
		}
	}
	return h
}

// overrideLine is one override as the header shows it (B19, B25): "override: <rule>", then
// "severity <s>" and "params.<key> +add -remove" joined by ", ", then the quoted reason. Rule
// IDs are checked ASCII; words and the reason are redacted, a word that holds the line's own
// punctuation or a quote is quoted, and the reason's line breaks and tabs print as single spaces.
func overrideLine(o config.Override) string {
	var parts []string
	if o.Severity != "" {
		parts = append(parts, "severity "+o.Severity)
	}
	for _, k := range slices.Sorted(maps.Keys(o.Params)) {
		p := "params." + k
		for _, w := range o.Params[k].Add {
			p += " +" + headerWord(w)
		}
		for _, w := range o.Params[k].Remove {
			p += " -" + headerWord(w)
		}
		parts = append(parts, p)
	}
	return "override: " + o.Rule + " " + strings.Join(parts, ", ") + " (" + config.Quote(strings.Join(strings.Fields(secrets.Redact(o.Reason)), " ")) + ")"
}

// headerWord is an override word as overrideLine prints it: redacted, then quoted when it holds
// a character that separates the line's parts (",", "(", ")", a quote, a backslash or a space).
func headerWord(w string) string {
	w = secrets.Redact(w)
	if strings.ContainsAny(w, ",()\"\\ ") {
		return config.Quote(w)
	}
	return w
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// printVerdict prints what comes before the rules notes (cli#102): the verdict line (not in
// the helper's calls, as auditHeader), the status line, the header, the config loosenings, the
// notes indented two spaces, the failing changes, and then the other config changes (A8); each
// group after the header opens its own section (cli#109). When audit wrote the lockfile
// itself, the notes telling the user to run lock --update are left out.
// exit is the final exit code; failingChanges the changes that fail the gate; failing the
// findings at or above failOn; raised what judgeAgainstBase raised from 0 (verdictRaise).
func printVerdict(p report.Printer, res lock.GateResult, changes []lock.Change, wrote bool,
	cfgChanges []config.Change, header []string, exit, failingChanges, failing int,
	failOn rules.Severity, rulesRan bool, raised raisedBy, all, helper bool) {
	p.Section()
	if !helper {
		lead, body := verdictLine(res.Status, exit, failingChanges, failing, failOn, rulesRan, wrote, raised)
		style := report.BoldRed
		if lead == "PASS" {
			style = report.BoldGreen
		}
		p.Line(lead, style, body)
	}
	p.Line("", report.Plain, "fastassert.lock: "+res.Status)
	for _, h := range header {
		p.Line("", report.Plain, h)
	}
	p.Section()
	for _, c := range cfgChanges {
		if c.Loosens {
			p.Line("GATE.config-loosened high", report.Red, ": "+describeConfigChange(c))
		}
	}
	p.Section()
	for _, n := range report.DropUpdateHint(res.Notes, wrote) {
		p.Line("", report.Plain, "  "+n)
	}
	report.WriteChanges(p, changes, namedOf(res.Named, true), true, all)
	p.Section()
	for _, c := range cfgChanges {
		if !c.Loosens {
			p.Line("config info", report.Dim, ": "+describeConfigChange(c))
		}
	}
}

// verdictLine is line 1 as a lead and the rest (cli#102, item 4): "PASS: <lock>; <rules>" for
// exit 0, "FAIL: …" for 1, "ERROR: fastassert.lock <status> (exit <n>)" from 2. <lock> is the
// status with at most one note: "(written)", the failing changes, or what judgeAgainstBase
// raised; <rules> counts the findings at or above failOn, or says the rules did not run.
func verdictLine(status string, exit, failingChanges, failing int, failOn rules.Severity, rulesRan, wrote bool, raised raisedBy) (string, string) {
	if exit >= 2 {
		return "ERROR", fmt.Sprintf(": fastassert.lock %s (exit %d)", status, exit)
	}
	lead := "PASS"
	if exit != 0 {
		lead = "FAIL"
	}
	lockPart := "fastassert.lock " + status
	var why []string
	if raised.removed {
		why = append(why, "removed from the base")
	}
	if raised.loosening {
		why = append(why, "loosening needs approval")
	}
	switch {
	case wrote:
		lockPart += " (written)"
	case failingChanges > 0:
		lockPart += " (" + plural(failingChanges, "failing change") + ")"
	case len(why) > 0:
		lockPart += " (" + strings.Join(why, ", ") + ")"
	}
	rulesPart := "rules not run"
	switch {
	case !rulesRan:
	case failing > 0:
		rulesPart = fmt.Sprintf("%s at or above %s", plural(failing, "finding"), failOn)
	default:
		rulesPart = fmt.Sprintf("no finding at or above %s", failOn)
	}
	return lead, ": " + lockPart + "; " + rulesPart
}

// namedOf is the changes a verdict names that fail the gate (failing) or that do not.
func namedOf(named []lock.NamedChange, failing bool) []lock.NamedChange {
	var out []lock.NamedChange
	for _, n := range named {
		if (n.Class == "") == failing {
			out = append(out, n)
		}
	}
	return out
}

// describeConfigChange is `<key> [<item>] <old> -> <new>`, each %q-quoted (A7); the item is
// left out of a scalar change, which has none.
func describeConfigChange(c config.Change) string {
	s := fmt.Sprintf("%q", c.Key)
	if c.Item != "" {
		s += fmt.Sprintf(" %q", c.Item)
	}
	return s + fmt.Sprintf(" %q -> %q", c.Old, c.New)
}

// commitInputs reads the lockfiles and configs of HEAD and of base from their commit objects,
// never from the working tree (A3, CI with --base; A4). The workdir must be the repository root
// and base an ancestor of HEAD (else 4, R17). The effective config is the base's, in full (R4);
// HEAD's is parsed only to compare it with the base's (A7). base has passed checkBase.
func commitInputs(workdir, base string, stderr io.Writer) (*auditInputs, int) {
	head, bs, code := resolveBase(workdir, base, stderr)
	if code != 0 {
		return nil, code
	}
	baseCfg, code := commitConfig(bs, "the base", stderr)
	if code != 0 {
		return nil, code
	}
	headCfg, code := commitConfig(head, "HEAD", stderr)
	if code != 0 {
		return nil, code
	}
	if code, err := checkOverrides(headCfg); err != nil {
		say(stderr, "%s in HEAD commit %s: %v", config.FileName, head.SHA, err)
		return nil, code
	}
	if code := usableBaseOverrides(baseCfg, stderr); code != 0 {
		return nil, code
	}

	in := &auditInputs{
		cfg:         baseCfg,
		baseHasLock: bs.LockPresent,
		baseSHA:     bs.SHA,
		cfgChanges:  config.Compare(baseCfg, headCfg),
		strict:      baseCfg != nil && len(baseCfg.Approvers) > 0,
	}
	// The base is read first and kept as its names only, so its tree is garbage before HEAD's
	// is parsed: audit --base holds one full lockfile at a time (cli#46).
	l, state := commitLock(bs, "the base", io.Discard)
	in.baseNewer = state == lock.LockNewer
	if state == lock.LockPresent {
		in.baseLock = l.Names()
		in.baseRoles = l.Roles
		if in.baseRoles == nil {
			in.baseRoles = []string{} // read and parsed: a base with no roles is still a base
		}
	}
	in.head, in.state = commitLock(head, "HEAD", stderr)
	return in, 0
}

// resolveBase reads HEAD and base from their commit objects (A4) for a workdir that must be
// the repository root. base must be a proper ancestor of HEAD (else 4, R17); it has passed
// checkBase. On failure it prints and returns the exit code. Shared by audit and dump.
func resolveBase(workdir, base string, stderr io.Writer) (head, bs *gitread.Snapshot, code int) {
	ctx := context.Background()
	r := newGitReader(workdir)
	if err := r.CheckRoot(ctx); err != nil {
		return nil, nil, fail(stderr, pathCode(err, 3), err)
	}
	head, err := r.Snapshot(ctx, "HEAD")
	if err != nil {
		return nil, nil, fail(stderr, pathCode(err, 3), err)
	}
	// The base is resolved once: its SHA, not the name, is what the ancestry check and every
	// later read use. Nothing from it is used before that check passes.
	bs, err = r.Snapshot(ctx, base)
	if err != nil {
		return nil, nil, baseFailure(stderr, base, err)
	}
	ok, err := r.IsAncestor(ctx, bs.SHA, head.SHA)
	if err != nil {
		return nil, nil, baseFailure(stderr, base, err)
	}
	if bs.SHA == head.SHA {
		// A commit is its own ancestor; judged against itself, the change's config would be the
		// effective one.
		say(stderr, "--base resolves to HEAD itself (%s); pass the base commit (HEAD^1 on pull requests, the push's before)", head.SHA)
		return nil, nil, 4
	}
	if !ok {
		say(stderr, "--base %q (%s) is not an ancestor of HEAD (%s): judge the change against the commit it branches from; "+
			"a clone too shallow to hold their history also causes this (fetch-depth: 2 on pull requests; on push, fetch the before commit)",
			cutEcho(base), bs.SHA, head.SHA)
		return nil, nil, 4
	}
	return head, bs, 0
}

// baseFailure prints a git error about the base commit and returns its exit code. Code 3 is
// most often a base commit the clone does not hold (a shallow checkout), so it says to fetch it.
func baseFailure(stderr io.Writer, base string, err error) int {
	code := fail(stderr, pathCode(err, 3), err)
	if code == 3 {
		say(stderr, "--base %q: the base commit is not in this clone or is not a commit; fetch it first "+
			"(fetch-depth: 2 on pull requests; on push, fetch the before commit) and rerun", cutEcho(base))
	}
	return code
}

// commitConfig parses the fastassert.yaml a commit holds: nil when it has none, exit 4 when it
// is too large, 2 for its content.
func commitConfig(s *gitread.Snapshot, which string, stderr io.Writer) (*config.Config, int) {
	if s.Config == nil {
		return nil, 0
	}
	cfg, err := config.Parse(s.Config, now())
	if err != nil {
		code := 2
		if errors.Is(err, config.ErrTooLarge) {
			code = 4
		}
		say(stderr, "%s in %s commit %s: %v", config.FileName, which, s.SHA, err)
		return nil, code
	}
	return cfg, 0
}

// checkOverrides refuses overrides the rule pack cannot apply or that would do nothing (cli#117,
// B25): exit 2, or 3 when the embedded pack does not load. The working tree and HEAD only.
func checkOverrides(cfg *config.Config) (int, error) {
	if cfg == nil || len(cfg.Overrides) == 0 {
		return 0, nil
	}
	p, err := rules.Core()
	if err != nil {
		return 3, err
	}
	if err := rules.CheckOverrides(p, cfg.Overrides); err != nil {
		return 2, err
	}
	return 0, nil
}

// usableBaseOverrides keeps the parts of the base's overrides this fastassert can apply (cli#117
// D1): the base commit cannot be fixed by the change under review, so a stale part is skipped
// with a note on stderr (never stdout: json and sarif stay one document) instead of failing every
// PR. It runs before config.Compare, so a HEAD that drops the stale part is not a loosening.
func usableBaseOverrides(cfg *config.Config, stderr io.Writer) int {
	if cfg == nil || len(cfg.Overrides) == 0 {
		return 0
	}
	p, err := rules.Core()
	if err != nil {
		return fail(stderr, 3, err)
	}
	kept, skipped := rules.UsableOverrides(p, cfg.Overrides)
	for _, n := range skipped {
		notef(stderr, "override skipped: %s", n)
	}
	if len(skipped) > 0 {
		notef(stderr, "the base commit's %s has overrides this fastassert cannot apply; this run skips them, so a skipped part that made the gate stricter does not apply either", config.FileName)
	}
	cfg.Overrides = kept
	return 0
}

// commitLock reads the fastassert.lock a commit holds: absent, present and parsed, or
// unreadable (not a regular blob within the size cap, or not a lockfile), which it says on
// stderr.
func commitLock(s *gitread.Snapshot, which string, stderr io.Writer) (*lock.Lock, lock.LockState) {
	switch {
	case !s.LockPresent:
		return nil, lock.LockAbsent
	case !s.LockReadable:
		say(stderr, "%s in %s commit %s is not a regular file of at most %d bytes", lock.FileName, which, s.SHA, lock.MaxLockBytes)
		return nil, lock.LockUnreadable
	}
	l, err := lock.Read(s.Lock)
	if err != nil {
		say(stderr, "%s in %s commit %s: %v", lock.FileName, which, s.SHA, err)
		if lock.IsNewer(err) {
			return nil, lock.LockNewer
		}
		return nil, lock.LockUnreadable
	}
	return l, lock.LockPresent
}

// workTreeInputs reads the config and the lockfile from the working tree (A3, local; and the
// CI helper flow without --base). The base holds nothing.
func workTreeInputs(workdir string, stderr io.Writer) (*auditInputs, int) {
	cfg, err := config.Load(workdir, now())
	if err != nil {
		return nil, fail(stderr, pathCode(err, loadCode(err)), err)
	}
	if code, err := checkOverrides(cfg); err != nil {
		return nil, fail(stderr, code, err)
	}
	raw, err := lock.ReadFile(workdir)
	if err != nil {
		return nil, fail(stderr, pathCode(err, 3), err)
	}
	in := &auditInputs{cfg: cfg, raw: raw, state: lock.LockAbsent}
	if raw != nil {
		in.state = lock.LockPresent
		if in.head, err = lock.Read(raw); err != nil {
			say(stderr, "%v", err)
			in.head, in.state = nil, lock.LockUnreadable
			if lock.IsNewer(err) {
				in.state = lock.LockNewer
			}
		}
	}
	return in, 0
}

// writeFirst writes the roles in scope that the lockfile lacks, and only those (A6, P7): their
// files are taken from the run and merged again, so lock.Update accepts nothing else, and the
// lockfile records only its existing roles and these, never a declared role no run has written.
func writeFirst(workdir string, in *auditInputs, set *surface.Set, changes []lock.Change, fl *auditFlags, stdout, stderr io.Writer) int {
	write := map[string]bool{}
	for _, c := range changes {
		if c.Kind == "role-added" { // Diff reports only roles in scope
			write[c.Role] = true
		}
	}
	var files []*surface.File
	var roles []string
	for _, f := range set.Files {
		if write[f.Role] {
			files = append(files, f)
			if !slices.Contains(roles, f.Role) {
				roles = append(roles, f.Role)
			}
		}
	}
	if len(files) == 0 {
		// Only a scope can leave nothing: an unscoped run adds every role of the run.
		say(stderr, "role %q has no surface file in this run", strings.Join(fl.scope, ","))
		return 2
	}
	sub, err := surface.Merge(files)
	if err != nil {
		return fail(stderr, 2, err)
	}
	return acceptRun(workdir, in.cfg, sub, in.raw, roles, stdout, stderr)
}
