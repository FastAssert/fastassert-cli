package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/encode"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

const (
	msgNoMarker = "no .fastassert/run.json: run the test suite (its setup file writes the marker) before audit or lock --update"
	// hintNoRun is the next step when there is no run to read (D9).
	hintNoRun = `run your tests with @fastassert/mcp-test, or without tests: fastassert dump --cmd "<server command>"`
	// hintNoMarker is the next step when a test helper wrote surface files but no run marker:
	// its global setup, which writes the marker, is missing (final review, finding 1).
	hintNoMarker = "add the @fastassert/mcp-test global setup to your test config (it writes the run marker), then rerun the tests"
)

// lockFlags are lock's parsed flags.
type lockFlags struct{ update bool }

// newLockFlags returns lock's flag set and the flags it fills, shared by the parser and the help
// (cli#105, D3).
func newLockFlags() (*flag.FlagSet, *lockFlags) {
	fl := &lockFlags{}
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the flag package prints names raw; errors are printed escaped
	fs.BoolVar(&fl.update, "update", false, "write fastassert.lock from the last run (required)")
	return fs, fl
}

// say prints one "error: " stderr line, with known secrets redacted and escaped for the
// terminal. Untrusted strings in format's arguments must already be %q-quoted.
func say(w io.Writer, format string, a ...any) { label(w, "error: ", format, a...) }

// outLine prints one stdout line, with known secrets redacted and the whole line encoded for
// the terminal (A8).
func outLine(w io.Writer, s string) {
	_, _ = fmt.Fprintln(w, encode.Text(secrets.Redact(s)))
}

// now is the clock config.Load judges suppression dates by; injectable for tests.
var now = time.Now

// pathCode returns the exit code for err: a *surface.PathError's own code, else def.
func pathCode(err error, def int) int {
	var pe *surface.PathError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return def
}

// runLock implements `fastassert lock --update` (L2, L8, L10, L11, L16, L17). Exit codes: 0
// written, 2 a usage, input or role-order error, 3 an I/O error, 4 CI, an unsafe path, a cap,
// or a known secret.
func runLock(args []string, stdout, stderr io.Writer, getwd func() (string, error), getenv func(string) string) int {
	fs, fl := newLockFlags()
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeHelp(stdout, "lock", fs, helpBold(stdout, getenv))
			return 0
		}
		return parseFailure(stderr, "lock", fs, args, err)
	}
	switch {
	case fs.NArg() > 0:
		return usageError(stderr, "lock", "", "unexpected argument %q", cutEcho(fs.Arg(0)))
	case !fl.update:
		return usageError(stderr, "lock", "fastassert lock --update", "lock needs --update")
	}
	if IsCI(getenv) {
		say(stderr, "CI never writes the lockfile")
		return 4
	}

	workdir, err := getwd()
	if err != nil {
		return fail(stderr, 3, err)
	}
	cfg, err := config.Load(workdir, now())
	if err != nil {
		return fail(stderr, pathCode(err, loadCode(err)), err)
	}
	set, code := readRun(workdir, "before lock --update", stderr)
	if set == nil {
		return code
	}
	raw, err := lock.ReadFile(workdir)
	if err != nil {
		return fail(stderr, pathCode(err, 3), err)
	}
	return acceptRun(workdir, cfg, set, raw, nil, stdout, stderr)
}

// readRun reads and merges the surface files of the last run. On failure it prints the error
// and returns a nil set and the exit code. hint ends the message for a run with no files.
func readRun(workdir, hint string, stderr io.Writer) (*surface.Set, int) {
	// Checked before the files: what an unfinished dump left, or could not remove, is no run (cli#21).
	if marker, err := surface.ReadRunMarker(workdir); err == nil && marker == surface.GuardRunID {
		say(stderr, "the last dump did not finish, so the files in %s cannot be used", surface.SurfaceDir)
		hintf(stderr, "run fastassert dump again, or delete .fastassert and rerun the tests")
		return nil, 2
	}
	files, err := surface.ReadDir(workdir)
	if err != nil {
		if errors.Is(err, surface.ErrTooLarge) {
			return nil, fail(stderr, 4, err)
		}
		return nil, fail(stderr, pathCode(err, 2), err)
	}
	if len(files) == 0 {
		say(stderr, "no surface files in %s: run the test suite %s", surface.SurfaceDir, hint)
		hintf(stderr, "%s", hintNoRun)
		return nil, 2
	}
	set, err := surface.Merge(files)
	if err != nil {
		return nil, fail(stderr, 2, err)
	}
	// The redaction pass (cli#39): every later step (diff, gate, rules, the lockfile) sees only
	// redacted values, so lock --update and audit agree byte for byte.
	if set, err = report.RedactRun(set); err != nil {
		return nil, fail(stderr, 2, err)
	}
	return set, 0
}

// acceptRun writes fastassert.lock from set over the lockfile bytes raw (nil when there is
// none), shared by lock --update and audit's write-first path (A6): it checks the run marker,
// picks the role order, refuses known secrets left in identity fields, updates, writes and prints the
// summary. It returns the exit code. writing nil keeps every chosen role (lock --update); else
// the chosen order is narrowed to the roles of the existing lockfile and those in writing, so a
// declared role no run has written yet is not recorded as an empty role, and an update that
// changes anything beyond those roles is refused (2) before anything is written.
func acceptRun(workdir string, cfg *config.Config, set *surface.Set, raw []byte, writing []string, stdout, stderr io.Writer) int {
	marker, err := surface.ReadRunMarker(workdir)
	switch {
	case err != nil:
		return fail(stderr, pathCode(err, 2), err)
	case marker == "" && set.Method == surface.MethodTest:
		say(stderr, msgNoMarker)
		hintf(stderr, "%s", hintNoMarker)
		return 2
	case marker != "" && marker != set.RunID:
		say(stderr, "run ID %q does not match the run marker %q", set.RunID, marker)
		hintf(stderr, "rerun the test suite")
		return 2
	}

	var old *lock.Lock
	if raw != nil {
		if old, err = lock.Read(raw); err != nil {
			if lock.IsNewer(err) {
				// Rewriting would drop what the newer version added (cli#86).
				return fail(stderr, 2, err)
			}
			// R16: a conflicted or broken lockfile is recoverable by rewriting it from the run.
			notef(stderr, "existing fastassert.lock is unreadable (%v); rewriting from this run", err)
			old = nil
		}
	}

	roles, err := chooseRoles(cfg, old, set)
	if err != nil {
		return fail(stderr, 2, err)
	}
	if writing != nil {
		roles = slices.DeleteFunc(slices.Clone(roles), func(r string) bool {
			return !slices.Contains(writing, r) && (old == nil || !slices.Contains(old.Roles, r))
		})
	}
	if refused := checkSecrets(set, roles, nil, stderr); refused {
		return 4
	}
	u, data, err := lock.Update(old, set, roles)
	if err != nil {
		return updateFailure(stderr, err)
	}
	changes := lock.Diff(old, u.Set(), lock.DiffOptions{})
	if writing != nil {
		if c, ok := beyondWriting(changes, writing); ok {
			say(stderr, "%s roles or the lockfile changed beyond the roles being written (%s); run fastassert lock --update",
				config.FileName, describeChange(c))
			return 2
		}
	}
	if err := lock.WriteFiles(workdir, data); err != nil {
		return fail(stderr, pathCode(err, 3), err)
	}
	printSummary(stdout, changes, !bytes.Equal(raw, data))
	return 0
}

// beyondWriting returns the first change of an update that reaches past the roles being
// written: a role order, method or server change, a removed role, or any change of another
// role. The scoped local write must touch nothing it did not compare (A6).
func beyondWriting(changes []lock.Change, writing []string) (lock.Change, bool) {
	for _, c := range changes {
		switch {
		case c.Kind == "roles-reordered", c.Kind == "role-removed", c.Kind == "method-changed", c.Kind == "server-changed":
			return c, true
		case c.Role != "" && !slices.Contains(writing, c.Role):
			return c, true
		}
	}
	return lock.Change{}, false
}

// describeChange is a change's kind and its non-empty role, view and key, quoted.
func describeChange(c lock.Change) string {
	s := c.Kind
	for _, p := range [...][2]string{{"role", c.Role}, {"view", c.View}, {"key", c.Key}} {
		if p[1] != "" {
			s += fmt.Sprintf(" %s %q", p[0], p[1])
		}
	}
	return s
}

// loadCode is the exit code of a config.Load error that carries none of its own: a content
// error (*config.Error) is 2; anything else is an I/O error, 3.
func loadCode(err error) int {
	var ce *config.Error
	if errors.As(err, &ce) {
		return 2
	}
	return 3
}

// updateFailure prints an Update error and returns its exit code: 4 for a lockfile over the
// size cap, else 2.
func updateFailure(stderr io.Writer, err error) int {
	if errors.Is(err, lock.ErrTooLarge) {
		return fail(stderr, 4, err)
	}
	return fail(stderr, 2, err)
}

// chooseRoles picks the declared role order (L8, R14): fastassert.yaml's roles when it declares
// them (lock.Update checks they hold the run); else the existing lockfile's order when every
// role of the run is in it (so the resulting set equals it); else the run's only role; else an
// error naming the roles.
func chooseRoles(cfg *config.Config, old *lock.Lock, set *surface.Set) ([]string, error) {
	if cfg != nil && len(cfg.Roles) > 0 {
		return cfg.Roles, nil
	}
	var runRoles []string
	for _, f := range set.Files {
		if !slices.Contains(runRoles, f.Role) {
			runRoles = append(runRoles, f.Role)
		}
	}
	if old != nil {
		inOld := true
		for _, r := range runRoles {
			inOld = inOld && slices.Contains(old.Roles, r)
		}
		if inOld {
			return old.Roles, nil
		}
	}
	if old == nil && len(runRoles) == 1 {
		return runRoles, nil
	}
	// With a lockfile, the order to declare covers its roles too: roles: [ops] alone would
	// drop the others.
	if old != nil {
		union := slices.Clone(old.Roles)
		for _, r := range runRoles {
			if !slices.Contains(union, r) {
				union = append(union, r)
			}
		}
		runRoles = union
	}
	quoted := make([]string, len(runRoles))
	for i, r := range runRoles {
		quoted[i] = fmt.Sprintf("%q", r)
	}
	return nil, fmt.Errorf("roles %s have no order: add roles: [lowest, \u2026, highest] to %s", strings.Join(quoted, ", "), config.FileName)
}

// errRefused says that a refusal has been printed: the command exits 4.
var errRefused = errors.New("refused")

// sealSurface redacts f in place before dump or surface writes or prints it (cli#19), and refuses
// a known secret that redaction must not rewrite, as lock --update does. The server version, run
// ID and producer reach only the surface file, so they are checked here. vals are dump's forwarded
// values, redacted from a refusal.
func sealSurface(f *surface.File, vals map[string]string, stderr io.Writer) error {
	set, err := surface.Merge([]*surface.File{f})
	if err != nil {
		return err
	}
	if _, err := report.RedactRun(set); err != nil {
		return err
	}
	refused := checkSecrets(set, nil, vals, stderr)
	header := [][2]string{{"run ID", f.RunID}, {"producer name", f.Producer.Name}, {"producer version", f.Producer.Version}}
	if f.Server != nil {
		header = append(header, [2]string{"server version", f.Server.Version})
	}
	for _, h := range header {
		if p, ok := secrets.Holds(h[1]); ok {
			refused = true
			say(stderr, "the %s holds a known secret (%s); "+msgNoOverride, h[0], p)
		}
	}
	if refused {
		return errRefused
	}
	return nil
}

const msgNoOverride = "refusing to write it (no override)"

// A refusal prints at most maxRefusals lines, and quotes at most maxQuoted runes of a key or
// pointer: a line per token, each with its entry's whole key, would multiply a server's bytes into
// the CI log (cli#19).
const (
	maxRefusals = 20
	maxQuoted   = 256
)

// checkSecrets looks for known secrets (L16) in everything that reaches the lockfile: the
// server name and protocol versions, the declared roles, role and view names, evidence keys,
// and every key and value of every entry. An evidence key cut inside what may be a token is
// refused too (cutInSecret). It prints each refusal, naming where it is and the pattern, never
// the value, and reports whether anything was refused. vals, dump's forwarded values, are redacted
// from what it quotes. Nothing has an override: values were
// redacted by readRun (cli#39), so what is left is identity (a name or key) that redaction must
// not rewrite.
func checkSecrets(set *surface.Set, roles []string, vals map[string]string, stderr io.Writer) bool {
	refusals := 0
	noOverride := func(format string, a ...any) {
		if refusals++; refusals > maxRefusals {
			return
		}
		for i, v := range a { // before it is cut and %q escapes it, and the line again after
			if s, ok := v.(string); ok {
				a[i] = cutRunes(secrets.Redact(secrets.RedactValues(s, vals)), maxQuoted)
			}
		}
		say(stderr, "%s; "+msgNoOverride, secrets.RedactValues(fmt.Sprintf(format, a...), vals))
	}
	inRun := map[string]bool{}
	for _, f := range set.Files {
		inRun[f.Role] = true
	}
	for _, r := range roles {
		if p, ok := secrets.Holds(r); ok && !inRun[r] { // a role of the run is checked below
			noOverride("a declared role holds a known secret (%s)", p)
		}
	}
	if set.Server != nil {
		if p, ok := secrets.Holds(set.Server.Name); ok {
			noOverride("the server name holds a known secret (%s)", p)
		}
		for _, v := range set.ProtocolVersions {
			if p, ok := secrets.Holds(v); ok {
				noOverride("a server protocolVersion holds a known secret (%s)", p)
			}
		}
	}
	for _, f := range set.Files {
		if p, ok := secrets.Holds(f.Role); ok {
			noOverride("a role name holds a known secret (%s)", p)
			continue
		}
		if p, ok := secrets.Holds(f.View); ok {
			noOverride("a view name of role %q holds a known secret (%s)", f.Role, p)
			continue
		}
		var named map[[2]string]bool
		if len(f.Evidence) > 0 {
			named = entryEvidenceKeys(f)
		}
		for _, e := range f.Evidence {
			if p, ok := secrets.Holds(e.Key); ok {
				noOverride("role %q view %q: the key of evidence %s %s holds a known secret (%s)", f.Role, f.View, e.RuleID, e.Kind, p)
			} else if cutInSecret(e, named[[2]string{e.Kind, e.Key}]) {
				noOverride("role %q view %q: the key of evidence %s %s is cut inside what may be a known secret",
					f.Role, f.View, e.RuleID, e.Kind)
			}
		}
		for _, arr := range [...]struct {
			kind    string
			entries []any
		}{{"tools", f.Tools}, {"prompts", f.Prompts}, {"resources", f.Resources}} {
			for i, raw := range arr.entries {
				m, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				found := secrets.Find(m)
				if len(found) == 0 {
					continue
				}
				label := lock.KindLabel(arr.kind)
				key := lock.EntryKey(arr.kind, m)
				if p, ok := secrets.Holds(key); ok {
					noOverride("role %q view %q %s #%d: its key holds a known secret (%s)", f.Role, f.View, label, i+1, p)
					continue
				}
				for _, s := range found {
					if s.InKey {
						noOverride("role %q view %q %s %q: an object key in %q holds a known secret (%s)", f.Role, f.View, label, key, s.Pointer, s.Pattern)
						continue
					}
					// Defensive: readRun's redaction pass leaves no value match (secrets.FuzzMark).
					noOverride("role %q view %q %s %q: %q holds a known secret (%s) that redaction did not remove",
						f.Role, f.View, label, key, s.Pointer, s.Pattern)
				}
			}
		}
	}
	if refusals > maxRefusals {
		say(stderr, "known secrets not listed here: %d", refusals-maxRefusals)
	}
	return refusals > 0
}

// printSummary prints one line per change kind with its count, in name order, or a line saying
// the lockfile is up to date. rewritten reports whether the bytes changed anyway (for
// instance the server's protocol versions, which are never compared).
func printSummary(w io.Writer, changes []lock.Change, rewritten bool) {
	counts := map[string]int{}
	for _, c := range changes {
		counts[c.Kind]++
	}
	if len(counts) == 0 {
		if rewritten {
			outLine(w, "fastassert.lock rewritten; no surface changes")
		} else {
			outLine(w, "fastassert.lock is up to date")
		}
		return
	}
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		outLine(w, fmt.Sprintf("%s %d", k, counts[k]))
	}
}

// cutInSecret reports whether an evidence key may hold part of a token cut short. A mapped key
// (cli#128) is refused when its kept part ends in a cut token, however far back the token
// starts (an OpenAI key's length varies), unless it is a description-truncated record naming an
// entry of the file (ofEntry): that entry keeps the whole key, where Holds sees a whole token.
// An invalid tool name's key is the only copy of the name, and a hand-made run file can put a
// mapped key on any record. A 256-byte key of the old form, which a run file may still hold, is
// refused for every rule when it ends in a cut token or a pattern's prefix lies in its last 100
// bytes, as before cli#128.
func cutInSecret(e surface.Evidence, ofEntry bool) bool {
	if kept, ok := surface.EvidenceKeyKept(e.Key); ok {
		return (!ofEntry || e.RuleID != surface.RuleDescriptionTruncated) && secrets.EndsInCutToken(kept)
	}
	return len(e.Key) == surface.MaxEvidenceKey && (secrets.HoldsPrefix(e.Key) || secrets.EndsInCutToken(e.Key))
}

// entryEvidenceKeys is the set of the kind and evidence key of each entry of f.
func entryEvidenceKeys(f *surface.File) map[[2]string]bool {
	m := map[[2]string]bool{}
	for _, a := range [...]struct {
		kind    string
		entries []any
	}{{"tools", f.Tools}, {"prompts", f.Prompts}, {"resources", f.Resources}} {
		for _, raw := range a.entries {
			if e, ok := raw.(map[string]any); ok {
				m[[2]string{a.kind, surface.EvidenceKey(lock.EntryKey(a.kind, e))}] = true
			}
		}
	}
	return m
}
