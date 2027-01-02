package main

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// The help (cli#105, B21). Coding agents and people learn the CLI from it alone, and the site's
// docs and the v0.2 skill are checked against its goldens (testdata/help/), so it is complete,
// plain ASCII, at most helpWidth columns, and built from each command's own flag set.

// helpWidth is the widest help line.
const helpWidth = 80

// docsURL is where the help points for more.
const docsURL = "https://mcp.fastassert.ai/docs"

// exitLine is one exit code of a command and what it means.
type exitLine struct {
	Code int
	Text string
}

// cmdHelp is one command's help; the Flags section comes from the command's flag set.
type cmdHelp struct {
	Name, Summary, Usage string
	About                string // paragraphs separated by a blank line, wrapped at helpWidth
	Examples             []string
	Exits                []exitLine
}

// helpHeadings are the section headings, the only text help makes bold.
var helpHeadings = []string{"Usage:", "Commands:", "Get started:", "Config:", "Output:", "Flags:", "Examples:", "Exit codes:", "Learn more:"}

// helps holds each command's help. Exit codes follow the spec rows and the run functions'
// comments (runAudit, runLock, runDump, runSurface, runVersion).
var helps = map[string]cmdHelp{
	"audit": {
		Name:    "audit",
		Summary: "compare the last run with fastassert.lock and run the rules",
		Usage:   "fastassert audit [flags]",
		About: `Reads the surface files of the last run (.fastassert/surface/), compares
them with fastassert.lock and runs the rules. Locally, a run with no lockfile
writes it, and still exits 1 when a finding fails. CI never writes it.

The CI gate is --ci (or CI set) with --base, the commit the change is judged
against; fastassert.lock and fastassert.yaml are then read from the commits,
not the working tree. --role checks one role for a test helper: never a gate.

With -f json or -f sarif, stdout holds one document and the verdict goes to
stderr. When audit fails before a verdict (a bad flag, no run), stdout is
empty.`,
		Examples: []string{
			"fastassert audit",
			"fastassert audit -f json",
			"fastassert audit --ci --base HEAD^1",
		},
		Exits: []exitLine{
			{0, "no finding fails, and the surface matches fastassert.lock, or the lockfile was written, or, in CI with --init, neither HEAD nor the base has a lockfile"},
			{1, "the surface changed, a finding is at or above ci.failOn (high by default), or, in CI, neither HEAD nor the base has a lockfile (commit it, or pass --init), a role or view of the base lockfile that HEAD's lacks, or a config loosening when the base config names approvers"},
			{2, "a usage or config error, no surface files or run marker, a case-only name (fastassert.lock or fastassert.yaml in the working tree, .gitignore or .gitattributes when the lockfile is written, or fastassert.yaml in a commit, in another letter case), or, outside CI, an unreadable lockfile or one from a newer fastassert"},
			{3, "an I/O or git error, or a base commit this clone does not hold"},
			{4, "refused for safety: in CI, a lockfile the base has but HEAD lacks, or an unreadable one, or a --role that is not the base's roles; --base all zeros, resolving to HEAD itself, or not an ancestor of HEAD; a cap; an unsafe path"},
		},
	},
	"lock": {
		Name:    "lock",
		Summary: "write fastassert.lock from the last run",
		Usage:   "fastassert lock --update",
		About: `Writes fastassert.lock from the surface files of the last run, which your
tests or fastassert dump wrote. Run it to accept an intended change, then
commit the lockfile. CI never writes the lockfile: there it exits 4.`,
		Examples: []string{
			"fastassert lock --update",
		},
		Exits: []exitLine{
			{0, "fastassert.lock written"},
			{2, "a usage or config error, no surface files, no run marker after a test run, a run ID that does not match it, a role order error, a case-only name (fastassert.lock, .gitignore or .gitattributes in another letter case), or a lockfile from a newer fastassert"},
			{3, "an I/O error"},
			{4, "refused: in CI, an over-cap file, an unsafe path (a symlink or a FIFO), or a known secret in a name or key"},
		},
	},
	"dump": {
		Name:    "dump",
		Summary: "start the server and write what it exposes as surface files",
		Usage:   "fastassert dump --cmd <command> [flags]",
		About: `For a server with no test suite. Starts it with /bin/sh -c <command> in this
directory, lists its tools, prompts and resources, and writes
.fastassert/surface/<role>.json and the run marker. Stdout lists the written
paths; then run fastassert lock --update (first time) or fastassert audit.

Roles: default, when roles: in fastassert.yaml is absent or lists it, and each
role under ci.roleEnv. Each role is listed from its own start of the server,
with that role's pairs. A server that does not answer server/discover (an
older MCP server) is started twice for the first role: the first start detects
its protocol era. A role listed only in roles: is not dumped. --role picks one
of these.

First, dump checks its flags, config and env: names. After that, a plain dump
removes the surface files, marks the run incomplete and starts the server, so
if it fails from there on, none are left for audit. If the checks refuse, or
.fastassert/surface/ holds something dump did not write, the earlier files
stay. With --role the files hold that role only.
--crosscheck writes only .fastassert/crosscheck/. The server gets PATH, a
fresh empty HOME and the env: names of fastassert.yaml.

The server runs with this job's privileges. The clean environment is hygiene,
not isolation: the network is not isolated and containment is best-effort.
The server may also read the environment of the shell or CI step that runs
dump, so keep secrets out of it. On macOS, processes that detach (setsid and
a double fork) are not tracked and can outlive dump.

In CI (CI set), --base is required: fastassert.yaml is read from that commit,
never from the change. Linux and macOS only in v0.1.`,
		Examples: []string{
			`fastassert dump --cmd "node dist/server.js"`,
			`fastassert dump --cmd "python -m my_server" --role viewer`,
			`fastassert dump --cmd "node dist/server.js" --startup-timeout 1m`,
		},
		Exits: []exitLine{
			{0, "the surface files written"},
			{2, "a usage or config error, an unsupported OS, a role dump cannot reproduce, PATH or HOME in env:, or a case-only name (fastassert.yaml in the working tree or a commit, or a file in .fastassert/surface/ or .fastassert/crosscheck/, in another letter case)"},
			{3, "the server would not start, a protocol error, an I/O error, a git error, or a --base commit this clone does not hold"},
			{4, "refused: names that look sensitive without --allow-sensitive-env, CI without --base, --base all zeros, resolving to HEAD itself, or not an ancestor of HEAD, a forwarded value in a surface, a known secret in a name or key, a cap or time budget, a signal, a containment error, or an unsafe path"},
		},
	},
	"surface": {
		Name:    "surface",
		Summary: "write a surface file from a test helper's envelope on stdin",
		Usage:   "fastassert surface --stdin (--write | --print) [flags]",
		About: `Reads the version 1 envelope a test helper such as @fastassert/mcp-test
sends on stdin, and writes .fastassert/surface/<role>.json (<role>@<view>.json
for a --view other than default), or prints it with --print. The test helpers run it for you. --stdin and one of --write or --print
are required.`,
		Examples: []string{
			"fastassert surface --stdin --write",
			"fastassert surface --stdin --role viewer --write",
			"fastassert surface --stdin --print",
		},
		Exits: []exitLine{
			{0, "the surface file written or printed"},
			{2, "a flag or envelope format error, a run ID that does not match the run marker, or, with --write, a case-only name (a file in .fastassert/surface/ in another letter case)"},
			{3, "bad page data, or an I/O error"},
			{4, "a cap, an unsafe path, or a known secret in a name or key"},
		},
	},
	"version": {
		Name:    "version",
		Summary: "print the version",
		Usage:   "fastassert version [--json]",
		About: `Prints fastassert and its version. --json prints one JSON object, which the
test helpers read to check that the binary is this one.`,
		Examples: []string{
			"fastassert version",
			"fastassert version --json",
		},
		Exits: []exitLine{
			{0, "the version printed"},
			{2, "a usage error"},
		},
	},
}

// topHelp is the plain top-level help (D4, G-M3).
const topHelp = `fastassert - the contract lockfile and CI gate for what your MCP server
exposes to each agent role.

Usage:
  fastassert <command> [flags]

Commands:
  audit    compare the last run with fastassert.lock and run the rules
  lock     write fastassert.lock from the last run (lock --update)
  dump     start the server and write what it exposes as surface files
  surface  write a surface file from a test helper's envelope on stdin
  version  print the version
  help     print a command's help: fastassert help audit

Get started:
  With a test suite (vitest or Jest): add @fastassert/mcp-test and run your
  tests. The first run writes fastassert.lock; commit it. Then add the rules:
    fastassert audit
  Without tests: list the server once, write the lockfile and commit it:
    fastassert dump --cmd "node dist/server.js"
    fastassert lock --update
    fastassert audit
  When audit fails on a change you meant, accept it and commit the lockfile:
    fastassert lock --update
  In CI, the gate judges the change against its base commit:
    fastassert audit --ci --base HEAD^1

Config:
  fastassert.yaml is optional and needs schemaVersion: 1. roles lists
  the agent roles, lowest first; ci.roleEnv gives each role its environment;
  env names the variables dump forwards to the server.

Output:
  Results go to stdout and messages (error:, hint:, note:) to stderr.
  audit -f json prints one JSON document. Each command's help lists its exit
  codes.

Learn more:
  fastassert <command> --help
  ` + docsURL + "\n"

// helpBold reports whether help headings are bold (B21, cli#109 D2): on a terminal stdout only,
// with NO_COLOR empty or unset, TERM not dumb, and on Windows only in Windows Terminal. Unlike
// colorAuto, no CI variable counts, so help through a pipe is always plain for scripts and
// agents; a terminal in CI is bold.
func helpBold(stdout io.Writer, getenv func(string) string) bool {
	return isTerminal(stdout) && getenv("NO_COLOR") == "" && getenv("TERM") != "dumb" &&
		(goos != "windows" || getenv("WT_SESSION") != "")
}

// writeTopHelp prints the top-level help.
func writeTopHelp(w io.Writer, bold bool) {
	_, _ = io.WriteString(w, emphasise(topHelp, bold))
}

// writeHelp prints the help of command name, listing the flags of fs, its own flag set.
func writeHelp(w io.Writer, name string, fs *flag.FlagSet, bold bool) {
	h := helps[name]
	var b strings.Builder
	line := func(s string) { b.WriteString(s + "\n") }
	line("fastassert " + h.Name + " - " + h.Summary)
	line("")
	line("Usage:")
	line("  " + h.Usage)
	line("")
	for _, para := range strings.Split(h.About, "\n\n") {
		for _, l := range wrap(strings.Join(strings.Fields(para), " "), helpWidth) {
			line(l)
		}
		line("")
	}
	line("Flags:")
	for _, l := range flagLines(fs) {
		line(l)
	}
	line("")
	line("Examples:")
	for _, e := range h.Examples {
		line("  " + e)
	}
	line("")
	line("Exit codes:")
	for _, e := range h.Exits {
		for _, l := range hang(fmt.Sprintf("  %d  ", e.Code), e.Text) {
			line(l)
		}
	}
	line("")
	line("Learn more:")
	line("  fastassert --help")
	line("  " + docsURL)
	_, _ = io.WriteString(w, emphasise(b.String(), bold))
}

// flagLines lists fs's flags by name, each with its value name (the backticked word of its
// usage), its usage and any default; -f is shown with --format, and -h, --help comes last. The
// text column sits two spaces after the longest flag.
func flagLines(fs *flag.FlagSet) []string {
	type entry struct{ left, text string }
	var es []entry
	fs.VisitAll(func(f *flag.Flag) {
		if f.Name == "f" {
			return
		}
		value, usage := flag.UnquoteUsage(f)
		left := "--" + f.Name
		if f.Name == "format" && fs.Lookup("f") != nil {
			left = "-f, --format"
		}
		if value != "" {
			left += " <" + value + ">"
		}
		if d := f.DefValue; d != "" && d != "false" && d != "0" {
			// A string default is quoted, as flag.PrintDefaults quotes it; others are not.
			if g, ok := f.Value.(flag.Getter); ok {
				if _, isString := g.Get().(string); isString {
					d = strconv.Quote(d)
				}
			}
			usage += " (default " + d + ")"
		}
		es = append(es, entry{left, usage})
	})
	es = append(es, entry{"-h, --help", "print this help"})
	widest := 0
	for _, e := range es {
		widest = max(widest, len(e.left))
	}
	var out []string
	for _, e := range es {
		out = append(out, hang("  "+e.left+strings.Repeat(" ", widest-len(e.left)+2), e.text)...)
	}
	return out
}

// hang wraps text after lead, at helpWidth, indenting later lines to lead's width.
func hang(lead, text string) []string {
	lines := wrap(text, helpWidth-len(lead))
	for i := range lines {
		if i == 0 {
			lines[i] = lead + lines[i]
		} else {
			lines[i] = strings.Repeat(" ", len(lead)) + lines[i]
		}
	}
	return lines
}

// wrap breaks text into lines of at most width bytes at spaces; a longer word has a line of its
// own.
func wrap(text string, width int) []string {
	var lines []string
	cur := ""
	for _, word := range strings.Fields(text) {
		switch {
		case cur == "":
			cur = word
		case len(cur)+1+len(word) <= width:
			cur += " " + word
		default:
			lines = append(lines, cur)
			cur = word
		}
	}
	return append(lines, cur)
}

// emphasise makes each heading line of help bold when bold holds; nothing else is styled.
func emphasise(help string, bold bool) string {
	if !bold {
		return help
	}
	lines := strings.Split(help, "\n")
	for i, l := range lines {
		for _, h := range helpHeadings {
			if l == h {
				lines[i] = "\x1b[1m" + l + "\x1b[0m"
			}
		}
	}
	return strings.Join(lines, "\n")
}
