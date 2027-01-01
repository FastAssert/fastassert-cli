package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"sort"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// stdinVersion is the only stdin envelope version this binary reads (S3).
const stdinVersion = 1

// fail prints err on one stderr line and returns code. Known secrets in the message (an error
// may quote a server name, a tool name or a key) are redacted before it is encoded.
func fail(stderr io.Writer, code int, err error) int {
	label(stderr, "error: ", "%s", err.Error())
	return code
}

// maxEchoRunes bounds how much of an unknown envelope key is echoed back.
const maxEchoRunes = 64

// cutEcho returns at most the first maxEchoRunes runes of s, for echoing untrusted input. Known
// secret shapes are redacted first: a token cut across the limit would no longer match its
// pattern, and its first part would print raw (cli#105). A cut redaction marker is harmless.
func cutEcho(s string) string { return cutRunes(secrets.Redact(s), maxEchoRunes) }

// cutRunes returns at most the first n runes of s.
func cutRunes(s string, n int) string {
	k := 0
	for i := range s {
		if k == n {
			return s[:i]
		}
		k++
	}
	return s
}

// surfaceFlags are surface's parsed flags.
type surfaceFlags struct {
	stdin, write, print bool
	role, view          string
}

// newSurfaceFlags returns surface's flag set and the flags it fills, shared by the parser and
// the help (cli#105, D3). Text in backticks is the value's name in the help.
func newSurfaceFlags() (*flag.FlagSet, *surfaceFlags) {
	fl := &surfaceFlags{}
	fs := flag.NewFlagSet("surface", flag.ContinueOnError)
	// The flag package would print its error with the flag name raw; it is printed escaped.
	fs.SetOutput(io.Discard)
	fs.BoolVar(&fl.stdin, "stdin", false, "read the envelope from standard input (required)")
	fs.StringVar(&fl.role, "role", "default", "the `role` the surface belongs to")
	fs.StringVar(&fl.view, "view", surface.DefaultView, "the `view` of the role the surface belongs to")
	fs.BoolVar(&fl.write, "write", false, "write .fastassert/surface/<role>.json, or <role>@<view>.json for another view")
	fs.BoolVar(&fl.print, "print", false, "print the surface file to stdout instead of writing it")
	return fs, fl
}

// runSurface implements `fastassert surface --stdin` (S3, S11, S13). Exit codes: 0 written or
// printed, 2 flag or stdin-format error or a run ID that does not match the run marker, 3 bad
// page data or an I/O error, 4 a cap, an unsafe path or a known secret redaction must not rewrite.
func runSurface(args []string, stdin io.Reader, stdout, stderr io.Writer, getwd func() (string, error), getenv func(string) string) int {
	fs, fl := newSurfaceFlags()
	useStdin, role, view, write, printOut := &fl.stdin, &fl.role, &fl.view, &fl.write, &fl.print
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeHelp(stdout, "surface", fs, helpBold(stdout, getenv))
			return 0
		}
		return parseFailure(stderr, "surface", fs, args, err)
	}
	switch {
	case fs.NArg() > 0:
		return usageError(stderr, "surface", "", "unexpected argument %q", cutEcho(fs.Arg(0)))
	case !*useStdin:
		return usageError(stderr, "surface", "", "surface needs --stdin")
	case *write == *printOut:
		return usageError(stderr, "surface", "", "give exactly one of --write and --print")
	}

	data, err := io.ReadAll(io.LimitReader(stdin, surface.MaxRunBytes+1))
	if err != nil {
		return fail(stderr, 2, fmt.Errorf("reading stdin: %w", err))
	}
	if len(data) > surface.MaxRunBytes {
		say(stderr, "stdin is larger than %d bytes", surface.MaxRunBytes)
		return 4
	}
	// Only env's compact pages and strings outlive the decode: data is not used again and the
	// parsed envelope is unreachable once decodeEnvelope returns, so the two parsed trees of a
	// large input are never held at once.
	large := len(data) > 1<<20
	env, code := decodeEnvelope(data, stderr)
	if code != 0 {
		return code
	}
	// Collect now: with the default GOGC the heap would otherwise be allowed to double over the
	// envelope's tree before the next cycle, and Build's parse would sit on top of it (measured:
	// 33.5 MB of tiny objects peaks at 2.4 GiB without this call, 1.95 GiB with it). Small
	// inputs skip it; their trees are small.
	if large {
		runtime.GC()
	}

	workdir, err := getwd()
	if err != nil {
		return fail(stderr, 3, err)
	}
	if marker, err := surface.ReadRunMarker(workdir); err != nil {
		var pe *surface.PathError
		if errors.As(err, &pe) {
			return fail(stderr, pe.Code, err)
		}
		return fail(stderr, 2, err)
	} else if marker != "" && marker != env.runID {
		say(stderr, "run ID %q does not match the run marker %q", env.runID, marker)
		hintf(stderr, "rerun the test suite")
		return 2
	}

	f, out, err := surface.BuildSealed(surface.MethodTest, *role, *view, env.runID, env.producer, env.server, env.pages,
		func(f *surface.File) error { return sealSurface(f, nil, stderr) })
	if errors.Is(err, errRefused) {
		return 4
	}
	if err != nil {
		var be *surface.BuildError
		if errors.As(err, &be) {
			return fail(stderr, be.Code, err)
		}
		return fail(stderr, 2, err)
	}
	reportSurface(stderr, f, nil)
	if *printOut {
		if _, err := stdout.Write(out); err != nil {
			return fail(stderr, 3, err)
		}
		return 0
	}
	if _, err := surface.WriteEncoded(workdir, f, out); err != nil {
		var pe *surface.PathError
		if errors.As(err, &pe) {
			return fail(stderr, pe.Code, err)
		}
		return fail(stderr, 3, err)
	}
	return 0
}

// reportSurface prints a built surface's evidence lines and, when it has no entries, the
// empty-surface warning on stderr (shared by surface and dump). Each line also gets the value
// pass for vals, dump's forwarded values; surface passes nil, which changes nothing.
func reportSurface(stderr io.Writer, f *surface.File, vals map[string]string) {
	reportEvidence(stderr, f.Role, f.View, f.Evidence, len(f.Tools)+len(f.Prompts)+len(f.Resources) == 0, vals)
}

// reportEvidence is reportSurface from what it reads, so dump need not keep a role's tree.
func reportEvidence(stderr io.Writer, role, view string, evidence []surface.Evidence, empty bool, vals map[string]string) {
	for _, e := range evidence { // already sorted and deduplicated, as in the file
		// The key is value-redacted raw, before %q escapes it, and the line again after.
		line := fmt.Sprintf("%s %s %q", e.RuleID, e.Kind, secrets.RedactValues(e.Key, vals))
		if e.Digest != "" {
			line += " " + e.Digest
		}
		notef(stderr, "%s", secrets.RedactValues(line, vals))
	}
	if empty {
		notef(stderr, "surface for role %q view %q is empty", role, view)
	}
}

type envelope struct {
	runID    string
	producer surface.Producer
	server   *surface.Server
	pages    surface.Pages
}

// decodeEnvelope strictly decodes the S3 stdin envelope. The version is checked before any
// other key so a newer envelope gets the upgrade line, not an unknown-key error.
func decodeEnvelope(data []byte, stderr io.Writer) (*envelope, int) {
	bad := func(format string, a ...any) (*envelope, int) {
		say(stderr, "stdin: "+format, a...)
		return nil, 2
	}
	v, err := canon.ParseLimit(data, surface.MaxValues)
	if errors.Is(err, canon.ErrTooManyValues) {
		say(stderr, "stdin: %s", err.Error())
		return nil, 4
	}
	if err != nil {
		return bad("%s", err.Error())
	}
	top, ok := v.(map[string]any)
	if !ok {
		return bad("the envelope is not an object")
	}
	ver, ok := top["stdinVersion"].(float64)
	if !ok {
		return bad("stdinVersion is missing or not a number")
	}
	if ver != stdinVersion {
		if ver > stdinVersion {
			say(stderr, "stdin format version %s is newer than this binary supports (%d); upgrade fastassert",
				fmt.Sprintf("%.0f", ver), stdinVersion)
			return nil, 2
		}
		return bad("unsupported stdinVersion %v", ver)
	}
	for _, k := range sortedKeys(top) {
		switch k {
		case "stdinVersion", "producer", "runId", "server", "pages":
		default:
			return bad("unknown key %q", cutEcho(k))
		}
	}
	env := &envelope{}
	if env.runID, ok = top["runId"].(string); !ok {
		return bad("runId is missing or not a string")
	}
	// Checked here, before the run ID is compared with the marker or reaches a file.
	if !surface.ValidID(env.runID) {
		return bad("run ID %q must be 1 to 64 characters of [A-Za-z0-9_-] and not a Windows device name", cutEcho(env.runID))
	}
	pm, ok := top["producer"].(map[string]any)
	if !ok {
		return bad("producer is missing or not an object")
	}
	if env.producer.Name, env.producer.Version, ok = nameVersion(pm); !ok {
		return bad("producer must be exactly {name, version} strings")
	}
	if sv, present := top["server"]; present {
		sm, ok := sv.(map[string]any)
		if !ok || len(sm) != 3 {
			return bad("server must be exactly {name, version, protocolVersion}")
		}
		s := &surface.Server{}
		var ok1, ok2, ok3 bool
		s.Name, ok1 = sm["name"].(string)
		s.Version, ok2 = sm["version"].(string)
		s.ProtocolVersion, ok3 = sm["protocolVersion"].(string)
		if !ok1 || !ok2 || !ok3 {
			return bad("server must be exactly {name, version, protocolVersion} strings")
		}
		env.server = s
	}
	pg, ok := top["pages"].(map[string]any)
	if !ok {
		return bad("pages is missing or not an object")
	}
	for _, k := range sortedKeys(pg) {
		switch k {
		case "tools", "prompts", "resources", "resourceTemplates":
		default:
			return bad("unknown key %q in pages", cutEcho(k))
		}
	}
	for _, l := range [...]struct {
		key string
		dst *[]json.RawMessage
	}{
		{"tools", &env.pages.Tools}, {"prompts", &env.pages.Prompts},
		{"resources", &env.pages.Resources}, {"resourceTemplates", &env.pages.ResourceTemplates},
	} {
		list, present := pg[l.key]
		if !present {
			continue
		}
		arr, ok := list.([]any)
		if !ok {
			return bad("pages.%s is not an array", l.key)
		}
		for i, p := range arr {
			raw, err := canon.Compact(p)
			if err != nil {
				return bad("pages.%s: %s", l.key, err.Error())
			}
			arr[i] = nil // each parsed page is dropped once it is compacted
			*l.dst = append(*l.dst, raw)
		}
	}
	return env, 0
}

func nameVersion(m map[string]any) (name, version string, ok bool) {
	if len(m) != 2 {
		return "", "", false
	}
	name, ok1 := m["name"].(string)
	version, ok2 := m["version"].(string)
	return name, version, ok1 && ok2
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
