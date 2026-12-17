// Command fastassert is the FastAssert MCP CLI. Commands: `audit`, `lock --update`, `dump --cmd`,
// `surface --stdin`, `version` (and `version --json`) and `help`. Plain `fastassert` prints the
// top-level help and never runs `audit` (B21); in CI it exits 2 (spec, "CLI design standards").
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

// versionInfo is the `version --json` output; field order is the wire order (cli#22, R9).
type versionInfo struct {
	Product string `json:"product"`
	Version string `json:"version"`
}

// formatVersion is what `version` prints (cli#84): the release version as is; a dev build adds
// the first 12 hex of its commit and ", modified" for a dirty tree, so a bug report says which
// build ran. Audit output and surface files keep the plain version, so goldens do not vary.
func formatVersion(v string, settings []debug.BuildSetting) string {
	if v != "dev" {
		return v
	}
	var rev, modified string
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if rev == "" {
		return v
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if modified == "true" {
		return "dev (" + rev + ", modified)"
	}
	return "dev (" + rev + ")"
}

// buildSettings is the running binary's build stamp; none when it was not built by go build.
var buildSettings = func() []debug.BuildSetting {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Settings
	}
	return nil
}

// memLimit is the heap limit the binary sets when GOMEMLIMIT is not set (cli#46). It is soft:
// past it the GC runs harder rather than refusing, so the value caps bound the live heap and
// this keeps garbage from taking the peak past 1 GiB.
const memLimit = 896 << 20

// applyMemLimit sets memLimit unless the operator set GOMEMLIMIT (any value, off included),
// which the runtime has already applied.
func applyMemLimit(getenv func(string) string) {
	if getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memLimit)
	}
}

func main() {
	applyMemLimit(os.Getenv)
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getwd, os.Getenv))
}

// run executes the CLI and returns the exit code: 0 on success, 2 on a usage error.
// Only the command's result goes to stdout; errors go to stderr. getwd is called only by
// commands that use the working directory, so `version` and help work where it cannot be found.
// getenv is the only way a command reads the environment (L17), so tests never set process
// variables.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getwd func() (string, error), getenv func(string) string) int {
	// cli#109 D1: the stderr labels colour by the auto rule judged on stderr. A stderr already
	// marked (runHelp re-entering run) is left alone; audit's --color may still unmark it (D3).
	if _, ok := stderr.(colorStderr); !ok && colorAuto(stderr, getenv) {
		stderr = colorStderr{stderr}
	}
	if len(args) == 0 {
		// Bare fastassert prints the help (D1). In CI it also fails, so a mistyped
		// `run: npx fastassert` step cannot pass as a gate (G-M1).
		writeTopHelp(stdout, helpBold(stdout, getenv))
		if IsCI(getenv) {
			say(stderr, "no command given")
			hintf(stderr, "the gate is fastassert audit --ci --base HEAD^1")
			return 2
		}
		return 0
	}
	switch args[0] {
	case "audit":
		return runAudit(args[1:], stdout, stderr, getwd, getenv)
	case "surface":
		return runSurface(args[1:], stdin, stdout, stderr, getwd, getenv)
	case "lock":
		return runLock(args[1:], stdout, stderr, getwd, getenv)
	case "dump":
		return runDump(args[1:], stdout, stderr, getwd, getenv)
	case "version":
		return runVersion(args[1:], stdout, stderr, getenv)
	case "help":
		return runHelp(args[1:], stdin, stdout, stderr, getwd, getenv)
	case "--help", "-h", "-help":
		if len(args) > 1 {
			return usageError(stderr, "", "", "unexpected argument %q", cutEcho(args[1]))
		}
		writeTopHelp(stdout, helpBold(stdout, getenv))
		return 0
	}
	// "-" and "--" are no flags: they are unknown commands (outside review, finding 6).
	if strings.HasPrefix(args[0], "-") && args[0] != "-" && args[0] != "--" {
		return flagBeforeCommand(stderr, args[0])
	}
	return unknownCommand(stderr, args[0])
}

// runHelp implements `fastassert help [command]` (D1, G-B1): the top-level help for no word,
// for `help` itself and for a help flag; else the command's own --help, byte for byte.
func runHelp(args []string, stdin io.Reader, stdout, stderr io.Writer, getwd func() (string, error), getenv func(string) string) int {
	switch {
	case len(args) > 1:
		return usageError(stderr, "", "", "help takes one command name")
	case len(args) == 0 || slices.Contains([]string{"help", "--help", "-h", "-help"}, args[0]):
		writeTopHelp(stdout, helpBold(stdout, getenv))
		return 0
	case !slices.Contains(commandNames, args[0]):
		return unknownCommand(stderr, args[0])
	}
	return run([]string{args[0], "--help"}, stdin, stdout, stderr, getwd, getenv)
}

// flagBeforeCommand reports a flag given before any command (B5, D1): nothing runs. The hint
// names the canonical form of one of audit's flags (G-B3: the name only, never a value), points
// --version (any form, with or without a value) at `fastassert version`, or else at the help.
// Every hint runs as written: a value flag names its value, and --ci, --base and --init, which
// audit reads only together, are given with the others they need (outside review, finding 6).
func flagBeforeCommand(stderr io.Writer, arg string) int {
	hint := ""
	dashes := "-"
	if strings.HasPrefix(arg, "--") {
		dashes = "--"
	}
	name, _, _ := strings.Cut(arg[len(dashes):], "=")
	switch {
	case name == "version" || name == "v":
		hint = "fastassert version"
	case name == "ci" || name == "base":
		hint = "fastassert audit --ci --base <rev>"
	case name == "init":
		hint = "fastassert audit --ci --init --base <rev>"
	case !strings.HasPrefix(name, "-") && name != "":
		fs, _ := newAuditFlags()
		if fs.Lookup(name) != nil {
			if name == "f" {
				name = "format"
			}
			hint = "fastassert audit --" + name
			// A value flag's hint names its value, so the hint runs as written (finding 5).
			if v, _ := flag.UnquoteUsage(fs.Lookup(name)); v != "" {
				hint += " <" + v + ">"
			}
		}
	}
	return usageError(stderr, "", hint, "flags go after the command: %s", echoDashedArg(dashes, arg))
}

// echoDashedArg is a flag token as typed: its dashes and the rest under echoDashed's rule, so
// a token whose rest is not plain ("--format=x", "---ci") is quoted whole.
func echoDashedArg(dashes, arg string) string {
	return echoDashed(dashes, arg[len(dashes):])
}

// newVersionFlags returns version's flag set and its one flag (G-B5), shared by the parser and
// the help.
func newVersionFlags() (*flag.FlagSet, *bool) {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the flag package prints names raw; errors are printed escaped
	return fs, fs.Bool("json", false, `print {"product":"fastassert-mcp","version":"<version>"}`)
}

// runVersion implements `fastassert version` and `version --json` (cli#22, cli#84, R9).
func runVersion(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs, asJSON := newVersionFlags()
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// Help is honoured only when every token before the help flag is exactly --json
			// (repeats included: `version --json --json --help` prints the help); any other
			// token there is a usage error, so `version -json --help` exits 2 like
			// `version -json` (outside review, finding 7).
			for _, a := range args[:len(args)-len(fs.Args())-1] {
				if a != "--json" {
					return usageError(stderr, "version", "", "unexpected argument %q", cutEcho(a))
				}
			}
			writeHelp(stdout, "version", fs, helpBold(stdout, getenv))
			return 0
		}
		return parseFailure(stderr, "version", fs, args, err)
	}
	// Only `version` and `version --json` run, as before the flag set (B5, R9): any other form
	// that parses (--json twice, -json, --json=true or false, a stray word) stays a usage error.
	// The first token that is not a single leading --json is the one reported.
	for i, a := range args {
		if a != "--json" || i > 0 {
			return usageError(stderr, "version", "", "unexpected argument %q", cutEcho(a))
		}
	}
	if !*asJSON {
		outLine(stdout, "fastassert "+formatVersion(version, buildSettings())) // revision text is data: redact and escape
		return 0
	}
	out, err := json.Marshal(versionInfo{Product: "fastassert-mcp", Version: version})
	if err != nil { // two strings cannot fail to marshal
		say(stderr, "%v", err)
		return 3
	}
	_, _ = fmt.Fprintf(stdout, "%s\n", out)
	return 0
}
