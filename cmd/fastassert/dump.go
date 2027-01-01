package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/encode"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/mcpclient"
	"github.com/FastAssert/fastassert-cli/internal/probe"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// goos is runtime.GOOS; a var so a test can check the refusal on an OS without a tree kill.
var goos = runtime.GOOS

// listingClock is the time each role's listing gets after its two handshakes (D5). A var so
// tests can shrink it.
var listingClock = 30 * time.Second

// signalContext is dump's root ctx, ended by SIGINT, SIGTERM or SIGHUP (D6); a var so a test
// can end it at a chosen point.
var signalContext = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
}

// minLeak is the shortest forwarded value searched for in a surface (D13).
const minLeak = 8

// probeProc is what dump needs from a started server: the Conn mcpclient reads, the sticky
// containment error and the redacted stderr tail.
type probeProc interface {
	mcpclient.Conn
	Err() error
	Tail() string
}

// probeStart is probe.Start; a var so a test can inject a containment error.
var probeStart = func(ctx context.Context, s probe.Spec) (probeProc, error) {
	p, err := probe.Start(ctx, s)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// roleClock is the timeout of one role's List (D5): both handshakes, the kill between them and
// the listing. 63 s with the default 15 s startup timeout.
func roleClock(startup time.Duration) time.Duration {
	return 2*startup + probe.KillBound + listingClock
}

type dumpFlags struct {
	cmd, base           string
	hasBase             bool
	role                *string
	crosscheck, allowSE bool
	startup             time.Duration
}

// newDumpFlags returns dump's flag set and the flags it fills, shared by the parser and the
// help (cli#105, D3). Text in backticks is the value's name in the help.
func newDumpFlags() (*flag.FlagSet, *dumpFlags) {
	fl := &dumpFlags{}
	fs := flag.NewFlagSet("dump", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the flag package prints names raw; errors are printed escaped
	fs.StringVar(&fl.cmd, "cmd", "", "the server `command`, run as /bin/sh -c <command> (required)")
	fs.Func("role", "dump one `role` only: default or a ci.roleEnv role", func(s string) error {
		if fl.role != nil {
			return errors.New("--role is given once")
		}
		fl.role = &s
		return nil
	})
	fs.BoolVar(&fl.crosscheck, "crosscheck", false, "write .fastassert/crosscheck/ only; leave the surface files and run marker as they are")
	fs.BoolVar(&fl.allowSE, "allow-sensitive-env", false, "forward env: and ci.roleEnv names that look sensitive (TOKEN, SECRET, KEY, PASSWORD, CREDENTIAL, AUTH)")
	fs.DurationVar(&fl.startup, "startup-timeout", 15*time.Second, "the time each server start and handshake may take, as a `duration` such as 30s or 2m")
	fs.Func("base", "read fastassert.yaml from commit `rev` (CI only, where it is required)", func(s string) error {
		fl.base, fl.hasBase = s, true
		return nil
	})
	return fs, fl
}

// parseDumpFlags parses args. On failure, --help or an unsupported OS it prints and returns nil
// and the exit code. --help is read first, so the help prints on any OS.
func parseDumpFlags(args []string, stdout, stderr io.Writer, getenv func(string) string) (*dumpFlags, int) {
	fs, fl := newDumpFlags()
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		writeHelp(stdout, "dump", fs, helpBold(stdout, getenv))
		return nil, 0
	}
	if goos != "linux" && goos != "darwin" {
		say(stderr, "dump is not supported on %s in v0.1", goos)
		return nil, 2
	}
	if err != nil {
		return nil, parseFailure(stderr, "dump", fs, args, err)
	}
	switch {
	case fs.NArg() > 0:
		return nil, usageError(stderr, "dump", "", "unexpected argument %q", cutEcho(fs.Arg(0)))
	case fl.cmd == "":
		return nil, usageError(stderr, "dump", `fastassert dump --cmd "node dist/server.js"`, "dump needs --cmd <command>")
	case fl.startup <= 0:
		return nil, usageError(stderr, "dump", "", "--startup-timeout must be a positive duration, got %v", fl.startup)
	case fl.role != nil && !surface.ValidID(*fl.role):
		return nil, usageError(stderr, "dump", "", "--role %q is not a role name: 1 to 64 characters from A-Z, a-z, 0-9, _ and -", cutEcho(*fl.role))
	}
	return fl, 0
}

// dumpRole is one role to list: its name and roleEnv pairs.
type dumpRole struct {
	name    string
	roleEnv map[string]string
}

// runDump implements `fastassert dump` (cli#13, D1–D14). Exit codes: 0 written; 2 usage, an
// unsupported OS, a role dump cannot reproduce, invalid config, PATH or HOME forwarded; 3 a
// start failure, a protocol error or I/O; 4 sensitive env, CI without --base, a forwarded value
// in a surface, a known secret redaction must not rewrite, a cap, a budget, a signal, a containment error or a refused path.
func runDump(args []string, stdout, stderr io.Writer, getwd func() (string, error), getenv func(string) string) int {
	fl, code := parseDumpFlags(args, stdout, stderr, getenv)
	if fl == nil {
		return code
	}
	ci := IsCI(getenv)
	switch {
	case fl.hasBase && !ci:
		say(stderr, "--base is read only in CI")
		hintf(stderr, "--base is for CI runs (CI=true); drop it locally")
		return 2
	case ci && !fl.hasBase:
		say(stderr, "in CI, dump needs --base <rev>: the config (env:, roleEnv) is read from the base commit, never from the change")
		return 4
	case fl.hasBase:
		if code := checkBase("dump", fl.base, stderr); code != 0 {
			return code
		}
	}
	workdir, err := getwd()
	if err != nil {
		return fail(stderr, 3, err)
	}

	// The config: the working tree's locally, the base commit's only in CI (D4, S7, T4).
	var cfg *config.Config
	var notes []string
	if fl.hasBase {
		var bsha string
		cfg, bsha, code = baseConfig(workdir, fl.base, stderr)
		if code != 0 {
			return code
		}
		if cfg == nil {
			notes = append(notes, fmt.Sprintf("the base commit %s has no %s: nothing is forwarded and only role %q runs", bsha, config.FileName, "default"))
		}
	} else if cfg, err = config.Load(workdir, now()); err != nil {
		return fail(stderr, pathCode(err, loadCode(err)), err)
	}
	var names []string
	var roleEnv map[string]map[string]string
	var declared []string
	if cfg != nil {
		names, roleEnv, declared = cfg.Env, cfg.CI.RoleEnv, cfg.Roles
	}

	roles, code := dumpRoles(declared, roleEnv, fl.role, stderr)
	if code != 0 {
		return code
	}
	if cfg != nil && len(cfg.SensitiveEnv) > 0 && !fl.allowSE {
		quoted := make([]string, len(cfg.SensitiveEnv))
		for i, n := range cfg.SensitiveEnv {
			quoted[i] = fmt.Sprintf("%q", n)
		}
		say(stderr, "%s forwards names that look sensitive: %s; the server could read and leak them. Pass --allow-sensitive-env to forward them anyway",
			config.FileName, strings.Join(quoted, ", "))
		return 4
	}
	// Every role's environment is checked, and its banner built, before any server starts. The
	// HOME given here is a placeholder: each start gets its own directory.
	banners := map[string][]string{}
	vals := map[string]string{} // forwarded env: values by name, from every role
	for _, r := range roles {
		_, b, sec, err := probe.Env(getenv, names, r.roleEnv, "-")
		if err != nil {
			return fail(stderr, 2, err) // PATH or HOME named (probe.ErrReserved), or a bad name
		}
		banners[r.name] = b
		// A role's roleEnv pair replaces an env: name of the same name, so roles can forward
		// different sets: the union is redacted and searched for.
		for n, v := range sec {
			vals[n] = v
		}
	}

	// One notice line (cli#105 D10, G-M2): the fixed caveats first, then the command, cut and
	// quoted so a long or hostile --cmd cannot push them off the line. dump --help says more.
	mac := ""
	if goos == "darwin" {
		mac = "; on macOS the server can read this shell's environment and detached processes can outlive dump"
	}
	// A cut command says so, with the redacted command's length (final review, finding 4).
	shown := secrets.Redact(secrets.RedactValues(fl.cmd, vals))
	cut := ""
	if utf8.RuneCountInString(shown) > maxEchoRunes {
		cut = fmt.Sprintf(" (cut; %d bytes in all)", len(shown))
	}
	notef(stderr, "dump: containment is best-effort; network not isolated%s; the server runs with this job's privileges as %q%s (fastassert dump --help says more)",
		mac, cutEcho(shown), cut)
	for _, n := range notes {
		notef(stderr, "dump: %s", n)
	}
	// One environment line per role: names and sources only. Names match
	// ^[A-Za-z_][A-Za-z0-9_]*$ (probe.Env), so "; " cannot be forged by a name.
	for _, r := range roles {
		notef(stderr, "role %q environment: %s", r.name, strings.Join(banners[r.name], "; "))
	}

	runID, err := newDumpRunID()
	if err != nil {
		return fail(stderr, 3, err)
	}
	ctx, stop := signalContext()
	defer stop()

	// Every check has passed. An earlier run goes now: if this one fails, audit must not pass on
	// results that no longer describe the server (cli#21).
	if !fl.crosscheck {
		if err := surface.ClearSurface(workdir); err != nil {
			return fail(stderr, pathCode(err, 3), err)
		}
	}

	d := &dumper{getenv: getenv, names: names, cmd: fl.cmd, workdir: workdir, vals: vals}
	// One Client for every role, so the era is detected once (D3). mcpclient's guard closes the
	// Conn when the role's ctx ends, which kills the tree; the probe adds no ctx hook of its own.
	client := mcpclient.New(d.start, mcpclient.Options{StartupTimeout: fl.startup})
	// Per role only the encoded bytes and what the messages need are kept, never the tree, and
	// the run is refused past MaxRunBytes or MaxRunValues in total (what reading the run refuses
	// anyway): six roles of one near-cap page each held 1.8 GB (cli#46).
	type kept struct {
		role, view, count string
		evidence          []surface.Evidence
		empty             bool
	}
	out := map[string][]byte{}
	var done []kept
	var leak *[3]string // the first forwarded value found: name, role, where
	leaked := func() int {
		say(stderr, "the value of %s (forwarded by env:) appears in role %q %s; refusing to write it. Keep secrets out of tool, prompt and resource text",
			leak[0], leak[1], secrets.RedactValues(leak[2], vals))
		return 4
	}
	total, values := 0, 0
	for _, r := range roles {
		res, code := d.list(ctx, client, r, fl.startup, stderr)
		if code != 0 {
			return code
		}
		f, data, err := surface.BuildEncoded(surface.MethodDump, r.name, surface.DefaultView, runID,
			surface.Producer{Name: "fastassert", Version: version}, res.Server, res.Pages)
		if err != nil {
			var be *surface.BuildError
			code := 2
			if errors.As(err, &be) {
				code = be.Code
			}
			say(stderr, "role %q: %s", r.name, secrets.RedactValues(err.Error(), vals))
			return code
		}
		for _, n := range res.Notes {
			notef(stderr, "role %q: %s", r.name, secrets.RedactValues(n, vals))
		}
		if leak == nil {
			if name, where, ok := findForwarded(f, data, vals); ok {
				leak = &[3]string{name, f.Role, where}
			}
		}
		// Redacted after that search, which needs the raw bytes, and before anything is kept
		// (cli#19). After a leak nothing is written, so nothing is redacted either.
		if leak == nil {
			if data, code = sealDump(f, vals, stderr); code != 0 {
				return code
			}
		}
		// Past a run total the run stops here; a leak, in this role too, is named first, as
		// when every role lists.
		total += len(data)
		values += surface.EntryValues(f)
		if total > surface.MaxRunBytes || values > surface.MaxRunValues {
			if leak != nil {
				return leaked()
			}
			if total > surface.MaxRunBytes {
				say(stderr, "role %q takes the surface files past %d bytes in total", r.name, surface.MaxRunBytes)
			} else {
				say(stderr, "role %q takes the surface files past %d values in total", r.name, surface.MaxRunValues)
			}
			return 4
		}
		out[surface.FileName(r.name, surface.DefaultView)] = data
		done = append(done, kept{f.Role, f.View, countNote(f), f.Evidence, len(f.Tools)+len(f.Prompts)+len(f.Resources) == 0})
	}
	// D13: before anything is written, no forwarded value may sit in a surface.
	if leak != nil {
		return leaked()
	}
	for _, k := range done {
		reportEvidence(stderr, k.role, k.view, k.evidence, k.empty, vals)
	}
	// A signal after the last listing still stops the run before anything is written.
	if ctx.Err() != nil {
		say(stderr, "stopped by signal")
		return 4
	}

	sub, marker := "surface", runID
	if fl.crosscheck {
		sub, marker = "crosscheck", ""
	}
	paths, err := surface.ReplaceDir(workdir, sub, out, marker)
	if err != nil {
		return fail(stderr, pathCode(err, 3), err)
	}
	for _, p := range paths {
		outLine(stdout, p)
	}
	for _, k := range done {
		notef(stderr, "%s", k.count)
	}
	partial := false // --role left out roles dump could have listed
	if fl.role != nil && !fl.crosscheck {
		if all, _ := dumpRoles(declared, roleEnv, nil, io.Discard); len(all) > 1 {
			partial = true
			notef(stderr, "--role replaces %s: it now holds only role %q; run dump without --role before audit or lock --update", surface.SurfaceDir, *fl.role)
		}
	}
	// The next step, on a plain local dump only (cli#105): a hint, so the lockfile is not read.
	if !fl.crosscheck && !ci && !partial { // --base outside CI has already exited 2
		if _, err := os.Lstat(filepath.Join(workdir, lock.FileName)); errors.Is(err, fs.ErrNotExist) {
			hintf(stderr, "next, fastassert lock --update writes %s", lock.FileName)
		} else {
			hintf(stderr, "next, fastassert audit compares with %s", lock.FileName)
		}
	}
	return 0
}

// sealDump redacts a built role (sealSurface) and encodes it again. On a failure it prints why and
// returns the exit code.
func sealDump(f *surface.File, vals map[string]string, stderr io.Writer) ([]byte, int) {
	err := sealSurface(f, vals, stderr)
	if errors.Is(err, errRefused) {
		return nil, 4
	}
	var data []byte
	if err == nil {
		data, err = surface.Encode(f)
	}
	if err != nil {
		code := 2
		if errors.Is(err, surface.ErrTooLarge) {
			code = 4
		}
		say(stderr, "role %q: %s", f.Role, secrets.RedactValues(err.Error(), vals))
		return nil, code
	}
	return data, 0
}

// countNote is a role's count line after a write (cli#105 D10): Build puts resources and
// resource templates both in Resources, so that count is their sum. 1 is singular (finding 6).
func countNote(f *surface.File) string {
	return fmt.Sprintf("role %q: %s, %s, %s", f.Role, plural(len(f.Tools), "tool"), plural(len(f.Prompts), "prompt"), plural(len(f.Resources), "resource"))
}

// maxTailLines is the most server stderr lines writeTail prints (D11).
const maxTailLines = 30

// writeTail prints a failed server's stderr tail as a block (cli#105 D11): a lead note, then
// each line as "  | " plus the line redacted and escaped, so no server line can start with a
// label or a workflow command (encode.Text escapes every line separator but \n). One \r is
// dropped at each line's end and a final empty line is dropped; only the last 30 lines are
// shown, after a marker with no count (the probe already cut the tail to its last bytes). A
// tail of line ends only prints nothing, and an empty line prints as "  |" (finding 10).
func writeTail(w io.Writer, tail string) {
	if strings.Trim(tail, "\r\n") == "" {
		return
	}
	lines := strings.Split(tail, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	notef(w, "server stderr (last lines):")
	if len(lines) > maxTailLines {
		lines = lines[len(lines)-maxTailLines:]
		_, _ = fmt.Fprintf(w, "  | (earlier lines not shown; last %d lines)\n", maxTailLines)
	}
	for _, l := range lines {
		if l = strings.TrimSuffix(l, "\r"); l == "" {
			_, _ = fmt.Fprintln(w, "  |")
			continue
		}
		_, _ = fmt.Fprintf(w, "  | %s\n", encode.Text(secrets.Redact(l)))
	}
}

// dumpRoles picks the roles to list (D3): default first, when roles: is undeclared or lists it
// (or roleEnv names it), then the ci.roleEnv roles sorted. --role restricts it to one of them.
func dumpRoles(declared []string, roleEnv map[string]map[string]string, only *string, stderr io.Writer) ([]dumpRole, int) {
	var roles []dumpRole
	_, hasDefault := roleEnv["default"]
	if len(declared) == 0 || slices.Contains(declared, "default") || hasDefault {
		roles = append(roles, dumpRole{name: "default", roleEnv: roleEnv["default"]})
	}
	keys := make([]string, 0, len(roleEnv))
	for k := range roleEnv {
		if k != "default" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		roles = append(roles, dumpRole{name: k, roleEnv: roleEnv[k]})
	}
	if only != nil {
		for _, r := range roles {
			if r.name == *only {
				return []dumpRole{r}, 0
			}
		}
		return nil, usageError(stderr, "dump", "", "role %q cannot be dumped: dump runs %q only when roles: is absent or lists it, and each ci.roleEnv role", cutEcho(*only), "default")
	}
	if len(roles) == 0 {
		say(stderr, "no role to dump: roles: does not list %q and ci.roleEnv names no role", "default")
		return nil, 2
	}
	return roles, 0
}

// baseConfig reads fastassert.yaml from the base commit (nil when it has none) and returns the
// commit's SHA. The base is resolved as audit resolves it: a proper ancestor of HEAD, else 4.
func baseConfig(workdir, base string, stderr io.Writer) (*config.Config, string, int) {
	_, bs, code := resolveBase(workdir, base, stderr)
	if code != 0 {
		return nil, "", code
	}
	cfg, code := commitConfig(bs, "the base", stderr)
	return cfg, bs.SHA, code
}

// newDumpRunID is "dump-" and 16 hex characters from crypto/rand (D11).
func newDumpRunID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "dump-" + hex.EncodeToString(b[:]), nil
}

// dumper starts servers for the current role and remembers every Proc it started.
type dumper struct {
	getenv  func(string) string
	names   []string
	cmd     string
	workdir string

	role     dumpRole
	startErr error // the last start's own error: mcpclient keeps it out of its message
	procs    []probeProc
	homes    []string
	vals     map[string]string // forwarded env: values by name, for redaction
}

// start is the mcpclient.StartFunc: a fresh HOME (0700), the role's environment, probe.Start.
func (d *dumper) start(ctx context.Context) (mcpclient.Conn, error) {
	p, err := d.startOne(ctx)
	if err != nil {
		d.startErr = err
		return nil, err
	}
	return p, nil
}

func (d *dumper) startOne(ctx context.Context) (mcpclient.Conn, error) {
	home, err := os.MkdirTemp("", "fastassert-home-")
	if err != nil {
		return nil, err
	}
	d.homes = append(d.homes, home)
	env, _, _, err := probe.Env(d.getenv, d.names, d.role.roleEnv, home)
	if err != nil {
		return nil, err
	}
	p, err := probeStart(ctx, probe.Spec{Cmd: d.cmd, Dir: d.workdir, Env: env, Secrets: d.vals})
	if err != nil {
		return nil, err
	}
	d.procs = append(d.procs, p)
	return p, nil
}

// timesSuffix is the " (N times)" count probe appends to a repeated containment error.
var timesSuffix = regexp.MustCompile(` \(\d+ times\)$`)

// reportContainment closes every proc of the role and prints its containment errors: one
// refusal line when the process table was unreadable, then one line per distinct cause across
// all procs (the era fallback starts two). It reports whether the role was contained (cli#82).
func (d *dumper) reportContainment(role string, stderr io.Writer) bool {
	var causes, others []string
	seen := map[string]bool{}
	for _, p := range d.procs {
		_ = p.Close()
		perr := p.Err()
		if perr == nil {
			continue
		}
		es := []error{perr}
		if u, ok := perr.(interface{ Unwrap() []error }); ok {
			es = u.Unwrap()
		}
		for _, e := range es {
			list := errors.Is(e, probe.ErrListUnavailable)
			text := e.Error()
			if list {
				text = strings.TrimPrefix(text, probe.ErrListUnavailable.Error()+": ")
			}
			// The count differs per proc; the key ignores it, the printed text keeps the first.
			if key := fmt.Sprint(list, timesSuffix.ReplaceAllString(text, "")); !seen[key] {
				seen[key] = true
				if list {
					causes = append(causes, text)
				} else {
					others = append(others, text)
				}
			}
		}
	}
	if len(causes) > 0 {
		say(stderr, "refused: containment-unavailable")
	}
	for _, c := range causes {
		say(stderr, "role %q: cannot verify that the server's processes stopped: process listing unavailable (%s)", role, secrets.RedactValues(c, d.vals))
	}
	for _, o := range others {
		say(stderr, "role %q: the server's processes could not all be stopped: %s", role, secrets.RedactValues(o, d.vals))
	}
	return len(causes)+len(others) == 0
}

// list runs one role's listing under its clock. It returns the Result, or prints the failure
// and returns its exit code: 4 for a containment error or a signal, else mcpclient's code.
func (d *dumper) list(ctx context.Context, client *mcpclient.Client, r dumpRole, startup time.Duration, stderr io.Writer) (*mcpclient.Result, int) {
	d.role, d.procs, d.homes, d.startErr = r, nil, nil, nil
	rctx, cancel := context.WithTimeout(ctx, roleClock(startup))
	res, err := client.List(rctx)
	cancel()
	// mcpclient has closed every Conn; Close again (idempotent) so Tail below is complete.
	contained := d.reportContainment(r.name, stderr)
	for _, h := range d.homes {
		_ = os.RemoveAll(h)
	}
	switch {
	case !contained:
		return nil, 4
	case err == nil:
		return res, 0 // a signal after a good listing is caught before the next List or the write
	case ctx.Err() != nil:
		say(stderr, "stopped by signal")
		return nil, 4
	}
	code := 3
	var me *mcpclient.Error
	if errors.As(err, &me) {
		code = me.Code
	}
	say(stderr, "role %q: %s", r.name, secrets.RedactValues(err.Error(), d.vals))
	if d.startErr != nil {
		say(stderr, "role %q: %s", r.name, secrets.RedactValues(d.startErr.Error(), d.vals))
	}
	if code == 3 && len(d.procs) > 0 {
		writeTail(stderr, d.procs[len(d.procs)-1].Tail())
	}
	return nil, code
}

// findForwarded reports the first forwarded value of minLeak bytes or more found in data (an
// encoded surface) as JSON encodes it (D13), by name, and where: the entry's kind and key, or
// "outside the entries". The key is value-redacted before it is quoted, so its %q escaping
// cannot hide a value from the redaction. Names are tried in sorted order.
func findForwarded(f *surface.File, data []byte, vals map[string]string) (name, where string, ok bool) {
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Strings(names)
	// The file escapes a '[' after "##" (cli#45); undo it so a value holding "##[", or starting
	// with "[" or "#[" after '#' characters, is still found. "##\u" cannot come from any other
	// escape ('\\' is written as "\\\\"), so the reverse is exact.
	if esc := []byte(`##\u005b`); bytes.Contains(data, esc) { // a surface can be 32 MiB: copy only when needed
		data = bytes.ReplaceAll(data, esc, []byte("##["))
	}
	for _, n := range names {
		// A description is written with its line ends normalised and its end trimmed, so a value
		// with a last newline, or a CRLF, is there in that form (cli#19).
		forms := []string{vals[n]}
		if norm := canon.NormalizeDescription(vals[n]); norm != vals[n] {
			forms = append(forms, norm)
		}
		for _, v := range forms {
			if where, ok := findValue(f, data, v, vals); ok {
				return n, where, true
			}
		}
	}
	return "", "", false
}

// findValue is findForwarded for one value v.
func findValue(f *surface.File, data []byte, v string, vals map[string]string) (where string, ok bool) {
	if len(v) < minLeak {
		return "", false
	}
	needle, ok := jsonText(v)
	if !ok || !bytes.Contains(data, needle) {
		if cutInKey(f.Evidence, v) {
			return "outside the entries (server block or evidence)", true
		}
		if label, key, ok := cutInDescription(f, v); ok {
			return fmt.Sprintf("%s %q", label, secrets.RedactValues(key, vals)), true
		}
		return "", false
	}
	for _, l := range []struct {
		kind    string
		entries []any
	}{{"tool", f.Tools}, {"prompt", f.Prompts}, {"resource", f.Resources}} {
		for _, e := range l.entries {
			enc, err := canon.Compact(e)
			if err != nil || !bytes.Contains(enc, needle) {
				continue
			}
			return fmt.Sprintf("%s %q", l.kind, secrets.RedactValues(entryKey(e), vals)), true
		}
	}
	return "outside the entries (server block or evidence)", true
}

// cutInKey reports whether a mapped evidence key (cli#128) keeps the start of the value v cut
// short: its kept part ends in v's first 4 or more bytes (RedactValues' shortest fragment). The
// rest of v is in no file, so bytes.Contains cannot find it (cli#128). Only the
// kept part's end is read: a piece of v elsewhere in the key, or in its hash, is no cut value.
func cutInKey(ev []surface.Evidence, v string) bool {
	for _, e := range ev {
		kept, ok := surface.EvidenceKeyKept(e.Key)
		if !ok {
			continue
		}
		if endsInStart(kept, v) {
			return true
		}
	}
	return false
}

// cutInDescription reports the entry whose description Build cut (its evidence says so) inside the
// value v, by the same rule as cutInKey (cli#19).
func cutInDescription(f *surface.File, v string) (label, key string, ok bool) {
	cut := map[[2]string]bool{}
	for _, e := range f.Evidence {
		if e.RuleID == surface.RuleDescriptionTruncated {
			cut[[2]string{e.Kind, e.Key}] = true
		}
	}
	if len(cut) == 0 {
		return "", "", false
	}
	for _, l := range []struct {
		kind, label string
		entries     []any
	}{{"tools", "tool", f.Tools}, {"prompts", "prompt", f.Prompts}, {"resources", "resource", f.Resources}} {
		for _, e := range l.entries {
			m, _ := e.(map[string]any)
			d, _ := m["description"].(string)
			key := lock.EntryKey(l.kind, m) // as Build keys its evidence: a resource by its URI
			if cut[[2]string{l.kind, surface.EvidenceKey(key)}] && endsInStart(d, v) {
				return l.label, key, true
			}
		}
	}
	return "", "", false
}

// endsInStart reports whether s ends in the first 4 or more bytes of v, but not in all of it.
func endsInStart(s, v string) bool {
	for k := min(len(s), len(v)-1); k >= 4; k-- {
		if strings.HasSuffix(s, v[:k]) {
			return true
		}
	}
	return false
}

// jsonText is s as it appears inside a JSON string in a surface file (canonical escaping).
func jsonText(s string) ([]byte, bool) {
	enc, err := canon.Compact(s)
	if err != nil || len(enc) < 2 {
		return nil, false
	}
	return enc[1 : len(enc)-1], true
}

// entryKey is an entry's key: name, else uri, else uriTemplate.
func entryKey(e any) string {
	m, _ := e.(map[string]any)
	for _, k := range []string{"name", "uri", "uriTemplate"} {
		if s, ok := m[k].(string); ok {
			return s
		}
	}
	return ""
}
