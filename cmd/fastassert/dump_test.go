package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/gitread"
	"github.com/FastAssert/fastassert-cli/internal/probe"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The test binary doubles as the fake MCP server and as a dump process: TestMain picks the role
// from argv, because the server's environment is clean (only PATH, HOME and forwarded names
// reach it), so an env switch could not select a mode.
const (
	argFake = "fastassert-fake-mcp"
	argDump = "fastassert-run-dump"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == argFake {
		os.Exit(fakeMCP(os.Args[2], os.Args[3:]))
	}
	if len(os.Args) > 1 && os.Args[1] == argDump {
		os.Exit(run(os.Args[2:], os.Stdin, os.Stdout, os.Stderr, os.Getwd, os.Getenv))
	}
	os.Exit(m.Run())
}

const (
	fakeDiscoverBody = `{"resultType":"complete","supportedVersions":["2025-11-25","2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"none","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-fake","version":"2.0.0"}}}`
	fakeInitBody     = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"legacy-fake","version":"1.0.0"}}`
)

func fakeToolJSON(name, desc string) string {
	n, _ := json.Marshal(name)
	s := `{"name":` + string(n) + `,"inputSchema":{"type":"object"}`
	if desc != "" {
		d, _ := json.Marshal(desc)
		s += `,"description":` + string(d)
	}
	return s + "}"
}

// fakeMCP is the fake server. Modes:
//   - modern, legacy: one tool, in the 2026-07-28 or the 2025-11-25 era;
//   - echoerr NAME: writes NAME's value to stderr and exits 7 without answering;
//   - echodesc NAME: a modern server whose tool description holds NAME's value;
//   - dupname NAME: a modern server listing two tools named NAME's value;
//   - named NAME: a modern server listing "lookup" and a tool named NAME's value;
//   - rpcerr NAME PAD: tools/list answers an error whose message is PAD "x"s and NAME's value;
//   - roles: a modern server whose tool is tool_<FASTASSERT_ROLE>; role "broken" exits at once,
//     role "evid" also lists a tool whose name is skipped with evidence;
//   - envtools: a tool env_<NAME> per variable it received, and a tool "home" whose description
//     is HOME and its permissions;
//   - halfpage [NAME]: one tool whose inputSchema holds just over half the value cap;
//   - bigstrings [NAME]: one tool whose inputSchema holds 12 strings of 1 MiB; in both, role
//     "leak" (FASTASSERT_ROLE) also lists a tool "leaky" whose description holds NAME's value;
//   - planted: the redaction golden's tools, one per known token pattern;
//   - plantederr PAD: tools/list answers an error whose message is PAD "x"s, a space and a token;
//   - longdesc NAME PAD: a tool whose description is PAD "x"s, NAME's value and more text;
//   - plantedkey: a tool whose inputSchema has a property named like a token;
//   - slowlist: answers the handshake, never tools/list;
//   - slow [PIDFILE]: never answers; writes its pid and a sleeping child's pid to PIDFILE.
//
// Every other request gets -32601.
func fakeMCP(mode string, args []string) int {
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	legacy, answerList := false, true
	rpcErr := ""
	hostilePages, page := 0, 0
	var tools []string
	switch mode {
	case "modern":
		tools = []string{fakeToolJSON("lookup", "Looks something up.")}
	case "legacy":
		legacy = true
		tools = []string{fakeToolJSON("lookup", "Looks something up.")}
	case "echoerr":
		_, _ = fmt.Fprintf(os.Stderr, "starting\nconfig token=%s\nfatal: cannot start\n", os.Getenv(arg(0)))
		_ = os.Stdout.Close()
		_ = os.Stderr.Close()
		return 7
	case "echodesc":
		tools = []string{fakeToolJSON("leaky", "Calls the API with "+os.Getenv(arg(0))+".")}
	case "dupname": // two tools named NAME's value: a BuildError that quotes it
		tools = []string{fakeToolJSON(os.Getenv(arg(0)), ""), fakeToolJSON(os.Getenv(arg(0)), "")}
	case "named": // a tool named NAME's value (after PAD "x" and before TAIL "y" bytes), beside a valid one
		pad, _ := strconv.Atoi(arg(1))
		tail, _ := strconv.Atoi(arg(2))
		tools = []string{fakeToolJSON("lookup", ""), fakeToolJSON(strings.Repeat("x", pad)+os.Getenv(arg(0))+strings.Repeat("y", tail), "")}
	case "rpcerr": // tools/list answers a JSON-RPC error: PAD bytes of "x", then NAME's value
		n, _ := strconv.Atoi(arg(1))
		rpcErr = strings.Repeat("x", n) + os.Getenv(arg(0))
	case "roles":
		r := os.Getenv("FASTASSERT_ROLE")
		switch r {
		case "broken":
			return 0
		case "":
			r = "none"
		case "evid":
			tools = append(tools, fakeToolJSON("bad.name", ""))
		}
		tools = append(tools, fakeToolJSON("tool_"+r, ""))
	case "envtools":
		for _, kv := range os.Environ() {
			name, _, _ := strings.Cut(kv, "=")
			tools = append(tools, fakeToolJSON("env_"+name, ""))
		}
		home := os.Getenv("HOME")
		perm := "missing"
		if fi, err := os.Stat(home); err == nil { //nolint:gosec // G703: the fake reports the HOME dump gave it
			perm = fi.Mode().Perm().String()
		}
		tools = append(tools, fakeToolJSON("home", home+"|"+perm))
	case "hostilepages": // cli#46: 8 tools pages, each just under the per-message value cap
		hostilePages = 8
	case "bigpage": // cli#46: one tools page just under the per-message value cap
		hostilePages = 1
	case "halfpage", "bigstrings": // cli#46: two roles of halfpage pass the run's value total, three of bigstrings its byte total
		x := strings.Repeat("0,", surface.MaxValues/2+7) + "0"
		if mode == "bigstrings" {
			s := `"` + strings.Repeat("s", 1<<20) + `"`
			x = strings.Repeat(s+",", 11) + s
		}
		tools = []string{`{"name":"big","inputSchema":{"type":"object","x":[` + x + `]}}`}
		if os.Getenv("FASTASSERT_ROLE") == "leak" {
			tools = append(tools, fakeToolJSON("leaky", "Calls the API with "+os.Getenv(arg(0))+"."))
		}
	case "planted":
		for _, tl := range redactionRun().tools {
			b, _ := json.Marshal(tl)
			tools = append(tools, string(b))
		}
	case "plantederr":
		n, _ := strconv.Atoi(arg(0))
		rpcErr = strings.Repeat("x", n) + " " + ghToken
	case "longdesc":
		n, _ := strconv.Atoi(arg(1))
		tools = []string{fakeToolJSON("leaky", strings.Repeat("x", n)+os.Getenv(arg(0))+" and more")}
	case "plantedkey":
		tools = []string{`{"name":"t","inputSchema":{"type":"object","properties":{"` + ghToken + `":{}}}}`}
	case "slowlist":
		answerList = false
	case "slow":
		if f := arg(0); f != "" {
			child := exec.Command("/bin/sleep", "60")
			if err := child.Start(); err != nil {
				return 2
			}
			pids := fmt.Sprintf("%d\n%d\n", os.Getpid(), child.Process.Pid)
			if err := os.WriteFile(f, []byte(pids), 0o600); err != nil {
				return 2
			}
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		return 0
	default:
		_, _ = fmt.Fprintln(os.Stderr, "unknown fake mode", mode)
		return 2
	}
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return 0
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(line, &req) != nil || req.ID == nil {
			continue // a notification
		}
		var out string
		switch {
		case req.Method == "server/discover" && !legacy:
			out = `"result":` + fakeDiscoverBody
		case req.Method == "initialize" && legacy:
			out = `"result":` + fakeInitBody
		case req.Method == "tools/list" && rpcErr != "":
			m, _ := json.Marshal(rpcErr)
			out = `"error":{"code":-32000,"message":` + string(m) + `}`
		case req.Method == "tools/list" && hostilePages > 0:
			page++
			n := surface.MaxValues/3 - 64 // {"a":{"b":{}}} is 3 values
			cursor := ""
			if page < hostilePages {
				cursor = `,"nextCursor":"c` + strconv.Itoa(page) + `"`
			}
			out = `"result":{"tools":[{"name":"t` + strconv.Itoa(page) + `","inputSchema":{"type":"object","x":[` +
				strings.Repeat(`{"a":{"b":{}}},`, n-1) + `{"a":{"b":{}}}]}}]` + cursor + `}`
		case req.Method == "tools/list" && answerList:
			out = `"result":{"tools":[` + strings.Join(tools, ",") + `]}`
		case req.Method == "tools/list":
			continue
		default:
			out = `"error":{"code":-32601,"message":"Method not found"}`
		}
		if _, err := os.Stdout.WriteString(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,` + out + "}\n"); err != nil {
			return 0
		}
	}
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// fakeCmd is the --cmd that runs this test binary as the fake server in mode.
func fakeCmd(mode string, args ...string) string {
	parts := []string{shQuote(os.Args[0]), argFake, mode}
	for _, a := range args {
		parts = append(parts, shQuote(a))
	}
	return strings.Join(parts, " ")
}

// pathEnv is a job environment holding PATH and vars.
func pathEnv(vars map[string]string) func(string) string {
	m := map[string]string{"PATH": os.Getenv("PATH")}
	for k, v := range vars {
		m[k] = v
	}
	return envOf(m)
}

func dumpIn(t *testing.T, dir string, getenv func(string) string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"dump"}, args...), strings.NewReader(""), &out, &errb, wd(dir), getenv)
	noRawStderr(t, errb.String())
	return code, out.String(), errb.String()
}

func fileAt(dir, rel string) string { return filepath.Join(dir, filepath.FromSlash(rel)) }

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// noOutput fails when dump left anything under .fastassert.
func noOutput(t *testing.T, dir string) {
	t.Helper()
	if exists(t, filepath.Join(dir, ".fastassert")) {
		t.Errorf(".fastassert was written: %s", listing(t, filepath.Join(dir, ".fastassert")))
	}
}

func surfaceJSON(t *testing.T, dir, rel string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(readFile(t, fileAt(dir, rel))), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func toolNames(t *testing.T, m map[string]any) []string {
	t.Helper()
	var names []string
	for _, x := range m["tools"].([]any) {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	return names
}

func hasString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestDumpUsage(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"dump", "-h"}, strings.NewReader(""), &out, &errb, wd(t.TempDir()), noEnv)
	if code != 0 || out.String() != readFile(t, helpGolden("dump")) ||
		!strings.Contains(out.String(), "removes the surface files") || errb.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

func TestDumpFlagErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no --cmd", nil, "dump needs --cmd"},
		{"empty --cmd", []string{"--cmd", ""}, "dump needs --cmd"},
		{"unknown flag", []string{"--cmd", "x", "--nope"}, "nope"},
		{"extra argument", []string{"--cmd", "x", "extra"}, `unexpected argument "extra"`},
		{"zero startup timeout", []string{"--cmd", "x", "--startup-timeout", "0s"}, "--startup-timeout"},
		{"negative startup timeout", []string{"--cmd", "x", "--startup-timeout", "-1s"}, "--startup-timeout"},
		{"bad startup timeout", []string{"--cmd", "x", "--startup-timeout", "soon"}, "startup-timeout"},
		{"two --role", []string{"--cmd", "x", "--role", "a", "--role", "b"}, "--role"},
		{"bad role name", []string{"--cmd", "x", "--role", "a/b"}, "--role"},
		{"--base outside CI", []string{"--cmd", "x", "--base", "HEAD^1"}, "--base is read only in CI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			code, out, errb := dumpIn(t, dir, pathEnv(nil), tc.args...)
			if code != 2 || !strings.Contains(errb, tc.want) || out != "" {
				t.Fatalf("exit %d stdout %q stderr %q, want 2 and %q", code, out, errb, tc.want)
			}
			noOutput(t, dir)
		})
	}
}

func TestDumpUnsupportedOS(t *testing.T) {
	old := goos
	goos = "windows"
	t.Cleanup(func() { goos = old })
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: [") // never read
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"))
	if code != 2 || !strings.Contains(errb, "dump is not supported on windows in v0.1") || out != "" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errb)
	}
	noOutput(t, dir)
}

// D5: 2 x startup + killBound + listingClock, 63 s by default.
func TestDumpRoleClock(t *testing.T) {
	if got := roleClock(15 * time.Second); got != 63*time.Second {
		t.Fatalf("roleClock(15s) = %v, want 63s", got)
	}
	if probe.KillBound != 3*time.Second || listingClock != 30*time.Second {
		t.Fatalf("probe.KillBound %v listingClock %v, want 3s and 30s", probe.KillBound, listingClock)
	}
}

func TestDumpRoleRefused(t *testing.T) {
	for _, tc := range []struct{ name, cfg, role string }{
		{"no config, unknown role", "", "admin"},
		{"roles without default", "schemaVersion: 1\nroles: [viewer]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n", "default"},
		{"declared role without roleEnv", "schemaVersion: 1\nroles: [viewer, admin]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n", "admin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.cfg != "" {
				writeConfig(t, dir, tc.cfg)
			}
			code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"), "--role", tc.role)
			if code != 2 || !strings.Contains(errb, strconv.Quote(tc.role)) {
				t.Fatalf("exit %d stderr %q, want 2 naming the role", code, errb)
			}
			noOutput(t, dir)
		})
	}
}

func TestDumpNoRoleToRun(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer]\n")
	code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"))
	if code != 2 || !strings.Contains(errb, "no role") {
		t.Fatalf("exit %d stderr %q", code, errb)
	}
	noOutput(t, dir)
}

func TestDumpReservedEnv(t *testing.T) {
	for _, cfg := range []string{
		"schemaVersion: 1\nci:\n  roleEnv:\n    default: {PATH: /tmp}\n",
		"schemaVersion: 1\nenv: [HOME]\n",
	} {
		dir := t.TempDir()
		writeConfig(t, dir, cfg)
		code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"))
		if code != 2 || !strings.Contains(errb, "cannot be forwarded") {
			t.Fatalf("%q: exit %d stderr %q, want 2", cfg, code, errb)
		}
		noOutput(t, dir)
	}
}

func TestDumpSensitiveEnv(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [API_TOKEN, PLAIN]\nci:\n  roleEnv:\n    default: {DB_PASSWORD: x}\n")
	env := pathEnv(map[string]string{"API_TOKEN": "tok-value-123456", "PLAIN": "plain-value"})
	code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("modern"))
	if code != 4 {
		t.Fatalf("exit %d stderr %q, want 4", code, errb)
	}
	for _, s := range []string{"API_TOKEN", "DB_PASSWORD", "--allow-sensitive-env"} {
		if !strings.Contains(errb, s) {
			t.Errorf("stderr %q does not name %s", errb, s)
		}
	}
	noOutput(t, dir)

	code, out, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("modern"), "--allow-sensitive-env")
	if code != 0 {
		t.Fatalf("with --allow-sensitive-env: exit %d stderr %q", code, errb)
	}
	want := []string{
		"best-effort",
		"network not isolated",
		"the server may read this shell's environment",
		"the server runs with this job's privileges as " + strconv.Quote(cutEcho(fakeCmd("modern"))),
		`note: role "default" environment: `,
		"API_TOKEN: forwarded from this job's environment (env:)",
		"PLAIN: forwarded from this job's environment (env:)",
		"DB_PASSWORD: set by ci.roleEnv",
		"HOME: a fresh empty directory",
	}
	if runtime.GOOS == "darwin" {
		want = append(want, "on macOS detached processes can outlive dump")
	}
	for _, s := range want {
		if !strings.Contains(errb, s) {
			t.Errorf("banner lacks %q:\n%s", s, errb)
		}
	}
	for _, v := range []string{"tok-value-123456", "plain-value"} {
		if strings.Contains(errb+out, v) {
			t.Errorf("a forwarded value was printed: %q", errb+out)
		}
	}
}

// The modern and legacy fakes both write surface/default.json and the marker, and lock --update
// then accepts the run with method dump.
func TestDumpThenLockUpdate(t *testing.T) {
	for _, mode := range []string{"modern", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd(mode))
			if code != 0 {
				t.Fatalf("dump: exit %d stderr %q", code, errb)
			}
			if out != ".fastassert/surface/default.json\n.fastassert/run.json\n" {
				t.Errorf("stdout = %q", out)
			}
			if !strings.Contains(errb, "prompts: not supported, capability not declared") {
				t.Errorf("stderr lacks the notes: %q", errb)
			}
			m := surfaceJSON(t, dir, ".fastassert/surface/default.json")
			runID, _ := m["runId"].(string)
			if m["method"] != "dump" || len(runID) != len("dump-")+16 || !strings.HasPrefix(runID, "dump-") {
				t.Errorf("method %v runId %q", m["method"], runID)
			}
			if _, err := strconv.ParseUint(strings.TrimPrefix(runID, "dump-"), 16, 64); err != nil {
				t.Errorf("run ID %q is not dump- and 16 hex", runID)
			}
			if p := m["producer"].(map[string]any); p["name"] != "fastassert" || p["version"] != version {
				t.Errorf("producer %v", p)
			}
			if got := readFile(t, fileAt(dir, ".fastassert/run.json")); !strings.Contains(got, runID) {
				t.Errorf("marker %q lacks %q", got, runID)
			}
			if names := toolNames(t, m); len(names) != 1 || names[0] != "lookup" {
				t.Errorf("tools %v", names)
			}
			code, _, errb = lockIn(t, dir, noEnv, "--update")
			if code != 0 {
				t.Fatalf("lock --update: exit %d stderr %q", code, errb)
			}
			if lf := readFile(t, lockPath(dir)); !strings.Contains(lf, `"method": "dump"`) {
				t.Errorf("lockfile lacks method dump:\n%s", lf)
			}
		})
	}
}

// Plain dump replaces every surface file; --crosscheck writes only crosscheck/ and leaves the
// surface files and the marker byte-identical.
func TestDumpReplacesAndCrosscheck(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "stale", tools: []any{tool("old", "")}})
	writeMarker(t, dir, "r1")
	if code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern")); code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb)
	}
	if exists(t, fileAt(dir, ".fastassert/surface/stale.json")) {
		t.Error("plain dump left an old surface file")
	}
	before := listing(t, fileAt(dir, ".fastassert/surface")) + readFile(t, fileAt(dir, ".fastassert/run.json")) +
		readFile(t, fileAt(dir, ".fastassert/surface/default.json"))
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("legacy"), "--crosscheck")
	if code != 0 || out != ".fastassert/crosscheck/default.json\n" {
		t.Fatalf("crosscheck: exit %d stdout %q stderr %q", code, out, errb)
	}
	after := listing(t, fileAt(dir, ".fastassert/surface")) + readFile(t, fileAt(dir, ".fastassert/run.json")) +
		readFile(t, fileAt(dir, ".fastassert/surface/default.json"))
	if before != after {
		t.Error("--crosscheck changed the surface files or the marker")
	}
	m := surfaceJSON(t, dir, ".fastassert/crosscheck/default.json")
	if m["method"] != "dump" {
		t.Errorf("crosscheck method %v", m["method"])
	}
}

// The child sees exactly PATH, HOME (a fresh 0700 directory, removed afterwards), the set env:
// names and the role's roleEnv pairs; an unset env: name is listed in the banner.
func TestDumpCleanEnvironment(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [FORWARD_ME, UNSET_ONE]\nci:\n  roleEnv:\n    default: {ROLE_VAR: r1}\n")
	env := pathEnv(map[string]string{"FORWARD_ME": "forwarded-value", "NOT_LISTED": "x", "UNSET_ONE": ""})
	code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("envtools"))
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb)
	}
	if !strings.Contains(errb, "UNSET_ONE: not set, not forwarded (env:)") {
		t.Errorf("banner lacks the unset name: %q", errb)
	}
	m := surfaceJSON(t, dir, ".fastassert/surface/default.json")
	names := toolNames(t, m)
	for _, n := range []string{"env_PATH", "env_HOME", "env_FORWARD_ME", "env_ROLE_VAR"} {
		if !hasString(names, n) {
			t.Errorf("the server did not get %s: %v", n, names)
		}
	}
	for _, n := range []string{"env_NOT_LISTED", "env_UNSET_ONE", "env_CI"} {
		if hasString(names, n) {
			t.Errorf("the server got %s: %v", n, names)
		}
	}
	var home string
	for _, x := range m["tools"].([]any) {
		if e := x.(map[string]any); e["name"] == "home" {
			home, _ = e["description"].(string)
		}
	}
	path, perm, _ := strings.Cut(home, "|")
	if perm != "-rwx------" {
		t.Errorf("HOME %q permissions %q, want -rwx------", path, perm)
	}
	if path == "" || exists(t, path) {
		t.Errorf("HOME %q was not removed", path)
	}
}

// Two roles through roleEnv: each has its own tools, and both files carry one run ID.
func TestDumpTwoRoles(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n    admin: {FASTASSERT_ROLE: admin}\n")
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"))
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb)
	}
	if out != ".fastassert/surface/admin.json\n.fastassert/surface/viewer.json\n.fastassert/run.json\n" {
		t.Errorf("stdout %q", out)
	}
	v := surfaceJSON(t, dir, ".fastassert/surface/viewer.json")
	a := surfaceJSON(t, dir, ".fastassert/surface/admin.json")
	if got := toolNames(t, v); len(got) != 1 || got[0] != "tool_viewer" {
		t.Errorf("viewer tools %v", got)
	}
	if got := toolNames(t, a); len(got) != 1 || got[0] != "tool_admin" {
		t.Errorf("admin tools %v", got)
	}
	if v["runId"] != a["runId"] {
		t.Errorf("run IDs differ: %v %v", v["runId"], a["runId"])
	}
	if code, _, errb := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("lock --update: exit %d stderr %q", code, errb)
	}

	// --role restricts the run to that role.
	code, out, errb = dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"), "--role", "admin")
	if code != 0 || out != ".fastassert/surface/admin.json\n.fastassert/run.json\n" {
		t.Fatalf("--role admin: exit %d stdout %q stderr %q", code, out, errb)
	}
}

// roles: [viewer] with roleEnv writes no default.json, and lock --update then succeeds.
func TestDumpDeclaredRolesWithoutDefault(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n")
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"))
	if code != 0 || out != ".fastassert/surface/viewer.json\n.fastassert/run.json\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errb)
	}
	if code, _, errb := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("lock --update: exit %d stderr %q", code, errb)
	}
}

// Undeclared roles: default first, then the roleEnv roles; evidence lines and the empty-surface
// warning come from the printer surface shares.
func TestDumpDefaultAndRoleEnvEvidence(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nci:\n  roleEnv:\n    evid: {FASTASSERT_ROLE: evid}\n")
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"))
	if code != 0 || out != ".fastassert/surface/default.json\n.fastassert/surface/evid.json\n.fastassert/run.json\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errb)
	}
	if !strings.Contains(errb, `note: MCP03.poison.tool-name-invalid tools "bad.name" sha256:`) {
		t.Errorf("stderr lacks the evidence line: %q", errb)
	}
	if got := toolNames(t, surfaceJSON(t, dir, ".fastassert/surface/default.json")); len(got) != 1 || got[0] != "tool_none" {
		t.Errorf("default tools %v", got)
	}
}

// A failing role writes nothing, and the earlier run is gone: audit must not judge results of a
// server that no longer starts (cli#21).
func TestDumpFailingRoleClearsEarlierRun(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, broken]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n    broken: {FASTASSERT_ROLE: broken}\n")
	old := []sf{{role: "viewer", tools: []any{tool("old", "")}}, {role: "broken", tools: []any{tool("old", "")}}}
	seedLock(t, dir, old...)
	newRun(t, dir, old...)
	if code, out, errb := auditIn(t, dir, noEnv); code != 0 {
		t.Fatalf("audit of the earlier run: exit %d stdout %q stderr %q", code, out, errb)
	}
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"))
	if code != 3 || out != "" {
		t.Fatalf("exit %d stdout %q stderr %q, want 3", code, out, errb)
	}
	if !strings.Contains(errb, `role "broken"`) {
		t.Errorf("stderr does not name the role: %q", errb)
	}
	if exists(t, fileAt(dir, ".fastassert/surface/viewer.json")) {
		t.Error("the earlier run's surface file is still there")
	}
	if id, err := surface.ReadRunMarker(dir); err != nil || id != "incomplete-write" {
		t.Errorf("run marker %q %v, want the guard", id, err)
	}
	if code, _, errb := auditIn(t, dir, noEnv); code != 2 || !strings.Contains(errb, "the last dump did not finish") {
		t.Errorf("audit after the failed dump: exit %d stderr %q, want 2 and the reason", code, errb)
	}
}

// Files of an earlier run that a failed dump could not remove are refused too: the guard marker
// stops audit as it stops lock --update (cli#21).
func TestUnfinishedDumpRefused(t *testing.T) {
	dir := t.TempDir()
	old := sf{role: "default", tools: []any{tool("old", "")}}
	seedLock(t, dir, old)
	newRun(t, dir, old)
	writeMarker(t, dir, "incomplete-write")
	const want = "error: the last dump did not finish, so the files in .fastassert/surface cannot be used\n" +
		"hint: run fastassert dump again, or delete .fastassert and rerun the tests\n"
	if code, out, errb := auditIn(t, dir, noEnv); code != 2 || out != "" || errb != want {
		t.Errorf("audit: exit %d stdout %q stderr %q, want 2 %q", code, out, errb, want)
	}
	if code, _, errb := lockIn(t, dir, noEnv, "--update"); code != 2 || errb != want {
		t.Errorf("lock --update: exit %d stderr %q, want 2 %q", code, errb, want)
	}
}

// Nothing is cleared before the last check, nor by --crosscheck; and a directory dump cannot
// clear stops it before the server starts.
func TestDumpClearsOnlyBeforeStart(t *testing.T) {
	earlier := func(t *testing.T) (string, func() string) {
		dir := t.TempDir()
		writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("old", "")}})
		writeMarker(t, dir, "r1")
		return dir, func() string {
			return listing(t, dir+"/.fastassert/surface") + readFile(t, fileAt(dir, ".fastassert/run.json"))
		}
	}
	t.Run("a refused environment", func(t *testing.T) {
		dir, state := earlier(t)
		writeConfig(t, dir, "schemaVersion: 1\nenv: [PATH]\n")
		before := state()
		if code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern")); code != 2 {
			t.Fatalf("exit %d stderr %q, want 2", code, errb)
		}
		if state() != before {
			t.Error("the earlier run changed")
		}
	})
	t.Run("a failed crosscheck", func(t *testing.T) {
		dir, state := earlier(t)
		before := state()
		if code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", "exit 7", "--crosscheck"); code != 3 {
			t.Fatalf("exit %d stderr %q, want 3", code, errb)
		}
		if state() != before {
			t.Error("the earlier run changed")
		}
	})
	t.Run("a foreign entry", func(t *testing.T) {
		dir, state := earlier(t)
		if err := os.WriteFile(fileAt(dir, ".fastassert/surface/notes.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		before, started := state(), filepath.Join(dir, "started")
		code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", "touch "+shQuote(started))
		if code != 4 || !strings.Contains(errb, "notes.txt") {
			t.Fatalf("exit %d stderr %q, want 4 naming the file", code, errb)
		}
		if exists(t, started) {
			t.Error("the server was started")
		}
		if state() != before {
			t.Error("the earlier run changed")
		}
	})
}

// An earlier file whose name differs only in letter case is cleared with the rest, not refused.
func TestDumpClearsOtherCase(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "Default", tools: []any{tool("old", "")}})
	writeMarker(t, dir, "r1")
	if code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern")); code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb)
	}
	if got := toolNames(t, surfaceJSON(t, dir, ".fastassert/surface/default.json")); len(got) != 1 || got[0] != "lookup" {
		t.Errorf("tools %q, want the new run's", got)
	}
	if l := listing(t, fileAt(dir, ".fastassert/surface")); strings.Count(l, ".json") != 1 || !strings.Contains(l, "default.json") {
		t.Errorf("surface files %q, want default.json only", l)
	}
}

// --role replaces the whole surface directory, so dump says so when it could have listed more.
func TestDumpRoleNote(t *testing.T) {
	const two = "schemaVersion: 1\nroles: [viewer, admin]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n    admin: {FASTASSERT_ROLE: admin}\n"
	const one = "schemaVersion: 1\nroles: [viewer, admin]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n"
	const note = `note: --role replaces .fastassert/surface: it now holds only role "viewer"; run dump without --role before audit or lock --update` + "\n"
	for name, c := range map[string]struct {
		cfg  string
		args []string
		want bool
	}{
		"one of two roles":     {two, []string{"--role", "viewer"}, true},
		"the only role":        {one, []string{"--role", "viewer"}, false},
		"every role":           {two, nil, false},
		"crosscheck, one role": {two, []string{"--role", "viewer", "--crosscheck"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, c.cfg)
			code, _, errb := dumpIn(t, dir, pathEnv(nil), append([]string{"--cmd", fakeCmd("roles")}, c.args...)...)
			if code != 0 || strings.Contains(errb, note) != c.want {
				t.Errorf("exit %d, note wanted %v, stderr %q", code, c.want, errb)
			}
			if c.want && strings.Contains(errb, "hint: next,") {
				t.Errorf("a hint to go on follows the note: %q", errb)
			}
		})
	}
}

// A start failure exits 3 with the server's stderr tail, the forwarded value redacted; the
// server's own exit status (7) never reaches dump's.
func TestDumpStartFailureTail(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
	env := pathEnv(map[string]string{"SERVICE_DSN": "dsn-value-0123456789"})
	code, out, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("echoerr", "SERVICE_DSN"))
	if code != 3 || out != "" {
		t.Fatalf("exit %d stdout %q stderr %q, want 3", code, out, errb)
	}
	if strings.Contains(errb, "dsn-value-0123456789") {
		t.Errorf("the forwarded value was printed: %q", errb)
	}
	for _, s := range []string{"config token=<redacted:SERVICE_DSN>", "fatal: cannot start"} {
		if !strings.Contains(errb, s) {
			t.Errorf("stderr lacks %q: %q", s, errb)
		}
	}
	noOutput(t, dir)
}

// setGOOS sets dump's goos for one test.
func setGOOS(t *testing.T, v string) {
	t.Helper()
	old := goos
	goos = v
	t.Cleanup(func() { goos = old })
}

// injectStartFailure makes every server start fail before anything runs.
func injectStartFailure(t *testing.T) {
	t.Helper()
	old := probeStart
	probeStart = func(context.Context, probe.Spec) (probeProc, error) {
		return nil, errors.New("injected start failure")
	}
	t.Cleanup(func() { probeStart = old })
}

// noticeLine is dump's safety notice (cli#105 D10, G-M2) for a command already %q-quoted.
func noticeLine(osName, quoted string) string {
	mac := ""
	if osName == "darwin" {
		mac = "; on macOS detached processes can outlive dump"
	}
	return "note: dump: containment is best-effort; network not isolated; the server may read this shell's environment" + mac +
		"; the server runs with this job's privileges as " + quoted + " (fastassert dump --help says more)\n"
}

// cli#105 D10, F2: before any server starts, stderr is the one-line notice, then one environment
// line per role in role order. Every forwarded and unset name is listed and no value is; the
// macOS clause prints on darwin only.
func TestDumpBanner(t *testing.T) {
	for _, osName := range []string{"darwin", "linux"} {
		t.Run(osName, func(t *testing.T) {
			setGOOS(t, osName)
			injectStartFailure(t)
			dir := t.TempDir()
			writeConfig(t, dir, "schemaVersion: 1\nenv: [FWD_ONE, UNSET_ONE]\nroles: [viewer, admin]\nci:\n  roleEnv:\n"+
				"    viewer: {ROLE_A: role-value-viewer}\n    admin: {ROLE_B: role-value-admin}\n")
			env := pathEnv(map[string]string{"FWD_ONE": "fwd-value-123456"})
			code, out, errb := dumpIn(t, dir, env, "--cmd", "node server.js --port 1")
			if code == 0 || out != "" {
				t.Fatalf("exit %d stdout %q stderr %q, want a start failure", code, out, errb)
			}
			common := "PATH: copied from this job; HOME: a fresh empty directory; " +
				"FWD_ONE: forwarded from this job's environment (env:); UNSET_ONE: not set, not forwarded (env:); "
			want := noticeLine(osName, `"node server.js --port 1"`) +
				`note: role "admin" environment: ` + common + "ROLE_B: set by ci.roleEnv\n" +
				`note: role "viewer" environment: ` + common + "ROLE_A: set by ci.roleEnv\n"
			if !strings.HasPrefix(errb, want) {
				t.Errorf("stderr starts\n%s\nwant\n%s", errb, want)
			}
			for _, s := range []string{"FWD_ONE", "UNSET_ONE", "ROLE_A", "ROLE_B", "best-effort", "network not isolated"} {
				if !strings.Contains(errb, s) {
					t.Errorf("stderr lacks %q: %q", s, errb)
				}
			}
			for _, v := range []string{"fwd-value-123456", "role-value-viewer", "role-value-admin"} {
				if strings.Contains(errb, v) {
					t.Errorf("stderr carries the value %q: %q", v, errb)
				}
			}
			if mac := strings.Contains(errb, "macOS"); mac != (osName == "darwin") {
				t.Errorf("goos %s: macOS clause printed %v: %q", osName, mac, errb)
			}
		})
	}
}

// Carried from the Task 2 review: a 1 MiB --cmd is echoed cut to 64 runes.
func TestDumpNoticeCutsCommand(t *testing.T) {
	setGOOS(t, "linux")
	injectStartFailure(t)
	cmd := strings.Repeat("a", 1<<20)
	code, _, errb := dumpIn(t, t.TempDir(), pathEnv(nil), "--cmd", cmd)
	if code == 0 {
		t.Fatalf("exit 0, want a start failure: %q", errb)
	}
	first, _, _ := strings.Cut(errb, "\n")
	// Final review, finding 4: a cut command says so, with the redacted command's byte length.
	if want := noticeLine("linux", `"`+strings.Repeat("a", 64)+`" (cut; 1048576 bytes in all)`); first+"\n" != want {
		t.Errorf("notice %q\nwant %q", first, want)
	}
	if len(errb) > 4096 {
		t.Errorf("stderr is %d bytes: the command was not cut", len(errb))
	}
	// A command of exactly 64 runes is not cut and has no marker.
	cmd = strings.Repeat("é", 64)
	_, _, errb = dumpIn(t, t.TempDir(), pathEnv(nil), "--cmd", cmd)
	first, _, _ = strings.Cut(errb, "\n")
	if want := noticeLine("linux", `"`+cmd+`"`); first+"\n" != want {
		t.Errorf("notice %q\nwant %q", first, want)
	}
}

// cli#105 D10, F1: after a successful write, one count line per role in role order; stdout is
// unchanged. A plain local dump ends with the next step: lock --update when fastassert.lock is
// missing, audit when it exists. --crosscheck prints the counts and no hint.
func TestDumpCountNotes(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\nci:\n  roleEnv:\n    viewer: {FASTASSERT_ROLE: viewer}\n    admin: {FASTASSERT_ROLE: admin}\n")
	counts := `note: role "admin": 1 tool, 0 prompts, 0 resources` + "\n" +
		`note: role "viewer": 1 tool, 0 prompts, 0 resources` + "\n"
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"))
	if code != 0 || out != ".fastassert/surface/admin.json\n.fastassert/surface/viewer.json\n.fastassert/run.json\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errb)
	}
	if want := counts + "hint: next, fastassert lock --update writes fastassert.lock\n"; !strings.HasSuffix(errb, want) {
		t.Errorf("stderr ends\n%s\nwant\n%s", errb, want)
	}
	if code, _, errb := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("lock --update: exit %d stderr %q", code, errb)
	}
	code, _, errb = dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"))
	if want := counts + "hint: next, fastassert audit compares with fastassert.lock\n"; code != 0 || !strings.HasSuffix(errb, want) {
		t.Errorf("exit %d stderr ends\n%s\nwant\n%s", code, errb, want)
	}
	code, out, errb = dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("roles"), "--crosscheck")
	if code != 0 || out != ".fastassert/crosscheck/admin.json\n.fastassert/crosscheck/viewer.json\n" ||
		!strings.HasSuffix(errb, counts) || strings.Contains(errb, "hint:") {
		t.Errorf("--crosscheck: exit %d stdout %q stderr %q", code, out, errb)
	}
}

// countNote counts resources and resource templates together: Build puts both in Resources.
func TestCountNote(t *testing.T) {
	f := &surface.File{Role: "r", Tools: []any{1, 2}, Prompts: []any{1}, Resources: []any{1, 2, 3}}
	if got, want := countNote(f), `role "r": 2 tools, 1 prompt, 3 resources`; got != want {
		t.Errorf("countNote = %q, want %q", got, want)
	}
	// Final review, finding 6: 1 is singular; 0 and more than 1 are plural.
	f = &surface.File{Role: "r", Tools: []any{1}, Resources: []any{1}}
	if got, want := countNote(f), `role "r": 1 tool, 0 prompts, 1 resource`; got != want {
		t.Errorf("countNote = %q, want %q", got, want)
	}
	f = &surface.File{Role: "r", Prompts: []any{1, 2}}
	if got, want := countNote(f), `role "r": 0 tools, 2 prompts, 0 resources`; got != want {
		t.Errorf("countNote = %q, want %q", got, want)
	}
}

// tailProc wraps a real Proc and reports a fixed stderr tail.
type tailProc struct {
	probeProc
	tail string
}

func (p tailProc) Tail() string { return p.tail }

// stderrLine is the D5 grammar every dump stderr line follows; server lines start with "  | ".
var stderrLine = regexp.MustCompile(`^(error|hint|note): |^  \| `)

// cli#105 D11: hostile server stderr is a block of escaped lines that can never start with a
// label or a workflow command.
func TestDumpTailBlockHostile(t *testing.T) {
	old := probeStart
	probeStart = func(ctx context.Context, s probe.Spec) (probeProc, error) {
		p, err := old(ctx, s)
		if err != nil {
			return nil, err
		}
		return tailProc{p, "ok\r\n::error::x\n##[group]y\n\x1b[31mz\na\u202eb\nmid\rline\n\xff\np\u2028q\nn\u0085el\nv\vt\nf\ff\nc\u009b31m\n  ::warning::x\n"}, nil
	}
	t.Cleanup(func() { probeStart = old })
	dir := t.TempDir()
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("echoerr", "NONE"))
	if code != 3 || out != "" {
		t.Fatalf("exit %d stdout %q stderr %q, want 3", code, out, errb)
	}
	block := "note: server stderr (last lines):\n" +
		"  | ok\n" +
		`  | \u003a:error::x` + "\n" +
		`  | ##\u005bgroup]y` + "\n" +
		`  | \u001b[31mz` + "\n" +
		`  | a\u202eb` + "\n" +
		`  | mid\u000dline` + "\n" +
		`  | \ufffd` + "\n" +
		`  | p\u2028q` + "\n" +
		`  | n\u0085el` + "\n" +
		`  | v\u000bt` + "\n" +
		`  | f\u000cf` + "\n" +
		`  | c\u009b31m` + "\n" +
		`  |   \u003a:warning::x` + "\n"
	if !strings.HasSuffix(errb, block) {
		t.Errorf("stderr ends\n%s\nwant\n%s", errb, block)
	}
	nerr, leads := 0, 0
	for _, line := range strings.Split(strings.TrimSuffix(errb, "\n"), "\n") {
		if !stderrLine.MatchString(line) {
			t.Errorf("stderr line outside the grammar: %q", line)
		}
		if strings.HasPrefix(line, "error: ") {
			nerr++
		}
		if strings.HasPrefix(line, "note: server stderr") {
			leads++
		}
	}
	if nerr != 1 || leads != 1 {
		t.Errorf("%d error lines and %d lead lines, want 1 and 1:\n%s", nerr, leads, errb)
	}
}

// D11, G-B4: at most the last 30 lines, after a marker with no count.
func TestDumpTailCap(t *testing.T) {
	var tail strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&tail, "line %d\n", i)
	}
	var b bytes.Buffer
	writeTail(&b, tail.String())
	want := "note: server stderr (last lines):\n  | (earlier lines not shown; last 30 lines)\n"
	for i := 1970; i < 2000; i++ {
		want += fmt.Sprintf("  | line %d\n", i)
	}
	if b.String() != want {
		t.Errorf("writeTail =\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	writeTail(&b, "x"+strings.Repeat("\n", 2000))
	want = "note: server stderr (last lines):\n  | (earlier lines not shown; last 30 lines)\n" + strings.Repeat("  |\n", 30)
	if b.String() != want {
		t.Errorf("2000 newlines: writeTail =\n%q\nwant\n%q", b.String(), want)
	}
	b.Reset()
	writeTail(&b, "")
	if b.Len() != 0 {
		t.Errorf("empty tail printed %q", b.String())
	}
}

// Final review, finding 10: an empty server line is "  |" with no trailing space, and a tail
// with no text (only line ends) prints no block at all.
func TestWriteTailEmptyLines(t *testing.T) {
	var b bytes.Buffer
	writeTail(&b, "a\n\r\nb\n")
	if want := "note: server stderr (last lines):\n  | a\n  |\n  | b\n"; b.String() != want {
		t.Errorf("writeTail = %q, want %q", b.String(), want)
	}
	for _, tail := range []string{"\n", "\r\n", "\n\n\n", strings.Repeat("\n", 2000)} {
		b.Reset()
		writeTail(&b, tail)
		if b.Len() != 0 {
			t.Errorf("tail %q printed %q", cutEcho(tail), b.String())
		}
	}
}

// Fix round 1: cutEcho redacts before it cuts, so a token across rune 64 leaves no raw part.
func TestCutEchoRedactsFirst(t *testing.T) {
	got := cutEcho(strings.Repeat("x", 49) + " " + ghToken)
	if strings.Contains(got, "a1B2a1B2") {
		t.Errorf("cutEcho printed part of the token: %q", got)
	}
}

// Fix round 1, end to end: dump's --cmd, an unknown command and an unknown flag holding a token
// across rune 64 print no part of it.
func TestEchoTokenAcrossCut(t *testing.T) {
	setGOOS(t, "linux")
	injectStartFailure(t)
	_, _, errb := dumpIn(t, t.TempDir(), pathEnv(nil), "--cmd", "node server.js --flag-padding-xxxxxxxxxxxxxxxx --t "+ghToken)
	if strings.Contains(errb, "a1B2a1B2") {
		t.Errorf("dump --cmd: part of the token printed: %q", errb)
	}
	pad := strings.Repeat("x", 49) + " " + ghToken
	for _, args := range [][]string{{pad}, {"audit", "--" + pad}} {
		var out, eb bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &eb, wd(t.TempDir()), noEnv)
		if code != 2 || strings.Contains(eb.String(), "a1B2a1B2") {
			t.Errorf("%q: exit %d, part of the token printed: %q", args[0], code, eb.String())
		}
	}
}

// D11: each tail line is redacted for known token shapes.
func TestWriteTailRedacts(t *testing.T) {
	var b bytes.Buffer
	writeTail(&b, "boot\nusing key "+ghToken+"\n")
	if strings.Contains(b.String(), ghToken) || !strings.Contains(b.String(), "  | using key ") {
		t.Errorf("writeTail = %q", b.String())
	}
	b.Reset()
	writeTail(&b, "using key \x1b[32m"+ghToken+"\x1b[0m\nusing key "+ghAppToken+"\n")
	if strings.Contains(b.String(), ghToken) || strings.Contains(b.String(), ghAppToken[:40]) || strings.Count(b.String(), "<redacted:github-token>") != 2 {
		t.Errorf("writeTail = %q", b.String())
	}
}

// D13: a forwarded value of 8 bytes or more in a surface stops the run; the message names the
// variable, the role and the entry key, never the value.
func TestDumpForwardedValueInSurface(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
	env := pathEnv(map[string]string{"SERVICE_DSN": "dsn-value-0123456789"})
	code, out, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("echodesc", "SERVICE_DSN"))
	if code != 4 || out != "" {
		t.Fatalf("exit %d stdout %q stderr %q, want 4", code, out, errb)
	}
	if strings.Contains(errb, "dsn-value-0123456789") {
		t.Errorf("the value was printed: %q", errb)
	}
	for _, s := range []string{"SERVICE_DSN", `role "default"`, `"leaky"`} {
		if !strings.Contains(errb, s) {
			t.Errorf("stderr lacks %q: %q", s, errb)
		}
	}
	noOutput(t, dir)

	// A value under 8 bytes is not searched for.
	env = pathEnv(map[string]string{"SERVICE_DSN": "short"})
	if code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("echodesc", "SERVICE_DSN")); code != 0 {
		t.Fatalf("short value: exit %d stderr %q", code, errb)
	}
}

// TestDumpRunTotals (cli#46): the surface files of one run hold at most MaxRunValues values
// together (what reading the run refuses), so two roles each under the per-file cap are refused
// at the second, before anything is written; a forwarded value in that second role is named
// first, as when every role lists.
func TestDumpRunTotals(t *testing.T) {
	cfg := func(second string) string {
		return "schemaVersion: 1\nenv: [SERVICE_DSN]\nroles: [default, viewer]\nci:\n  roleEnv:\n" +
			"    default: {FASTASSERT_ROLE: a}\n    viewer: {FASTASSERT_ROLE: " + second + "}\n"
	}
	cfg3 := func(third string) string {
		return "schemaVersion: 1\nenv: [SERVICE_DSN]\nroles: [default, viewer, zed]\nci:\n  roleEnv:\n" +
			"    default: {FASTASSERT_ROLE: a}\n    viewer: {FASTASSERT_ROLE: b}\n    zed: {FASTASSERT_ROLE: " + third + "}\n"
	}
	env := pathEnv(map[string]string{"SERVICE_DSN": "dsn-value-0123456789"})
	t.Run("total", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, cfg("b"))
		code, out, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("halfpage", "SERVICE_DSN"))
		if code != 4 || out != "" || !strings.Contains(errb, `role "viewer" takes the surface files past`) ||
			!strings.Contains(errb, "values in total") {
			t.Fatalf("exit %d stdout %q stderr %q, want 4 naming the value total", code, out, errb)
		}
		noOutput(t, dir)
	})
	t.Run("leak in the role past the total", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, cfg("leak"))
		code, out, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("halfpage", "SERVICE_DSN"))
		if code != 4 || out != "" || strings.Contains(errb, "in total") ||
			!strings.Contains(errb, "SERVICE_DSN") || !strings.Contains(errb, `role "viewer"`) {
			t.Fatalf("exit %d stdout %q stderr %q, want 4 naming the forwarded value first", code, out, errb)
		}
		if strings.Contains(errb, "dsn-value-0123456789") {
			t.Errorf("the value was printed: %q", errb)
		}
		noOutput(t, dir)
	})
	t.Run("bytes", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, cfg3("c"))
		code, out, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("bigstrings", "SERVICE_DSN"))
		if code != 4 || out != "" || !strings.Contains(errb, `role "zed" takes the surface files past`) ||
			!strings.Contains(errb, "bytes in total") {
			t.Fatalf("exit %d stdout %q stderr %q, want 4 naming the byte total", code, out, errb)
		}
		noOutput(t, dir)
	})
	t.Run("leak in the role past the byte total", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, cfg3("leak"))
		code, out, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("bigstrings", "SERVICE_DSN"))
		if code != 4 || out != "" || strings.Contains(errb, "in total") ||
			!strings.Contains(errb, "SERVICE_DSN") || !strings.Contains(errb, `role "zed"`) {
			t.Fatalf("exit %d stdout %q stderr %q, want 4 naming the forwarded value first", code, out, errb)
		}
		noOutput(t, dir)
	})
}

// The slow fake answers the handshake but never tools/list; a shrunk listingClock ends it with 4
// well before the 10 s request timeout.
func TestDumpListingClock(t *testing.T) {
	old := listingClock
	listingClock = 100 * time.Millisecond
	t.Cleanup(func() { listingClock = old })
	dir := t.TempDir()
	begin := time.Now()
	code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("slowlist"), "--startup-timeout", "1s")
	if code != 4 || !strings.Contains(errb, "time budget") {
		t.Fatalf("exit %d stderr %q, want 4 and the budget", code, errb)
	}
	if took := time.Since(begin); took > 9*time.Second {
		t.Errorf("took %v: the role clock did not end the listing", took)
	}
	noOutput(t, dir)
}

// containedProc wraps a real Proc and reports a containment error.
type containedProc struct{ probeProc }

func (containedProc) Err() error { return errors.New("probe: containment: injected survivor") }

func TestDumpContainmentError(t *testing.T) {
	old := probeStart
	probeStart = func(ctx context.Context, s probe.Spec) (probeProc, error) {
		p, err := old(ctx, s)
		if err != nil {
			return nil, err
		}
		return containedProc{p}, nil
	}
	t.Cleanup(func() { probeStart = old })
	dir := t.TempDir()
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"))
	if code != 4 || out != "" || !strings.Contains(errb, "injected survivor") {
		t.Fatalf("exit %d stdout %q stderr %q, want 4", code, out, errb)
	}
	noOutput(t, dir)
}

// errProc wraps a real Proc and reports a fixed containment error.
type errProc struct {
	probeProc
	err error
}

func (e errProc) Err() error { return e.err }

func injectErr(t *testing.T, err error) {
	t.Helper()
	old := probeStart
	probeStart = func(ctx context.Context, s probe.Spec) (probeProc, error) {
		p, perr := old(ctx, s)
		if perr != nil {
			return nil, perr
		}
		return errProc{p, err}, nil
	}
	t.Cleanup(func() { probeStart = old })
}

// cli#82: a failed process listing is one readable refusal, not a joined error with escaped newlines.
func TestDumpListUnavailableMessage(t *testing.T) {
	injectErr(t, errors.Join(fmt.Errorf("%w: ps: x", probe.ErrListUnavailable)))
	dir := t.TempDir()
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"))
	if code != 4 || out != "" {
		t.Fatalf("exit %d stdout %q stderr %q, want 4", code, out, errb)
	}
	if n := strings.Count(errb, "error: refused: containment-unavailable\n"); n != 1 {
		t.Errorf("%d refused lines in %q", n, errb)
	}
	if !strings.Contains(errb, "role \"default\": cannot verify that the server's processes stopped: process listing unavailable (ps: x)") {
		t.Errorf("no list cause line in %q", errb)
	}
	if i, j := strings.Index(errb, "refused: containment-unavailable"), strings.Index(errb, "cannot verify that"); i < 0 || j < i {
		t.Errorf("the refusal must come before the cause line: %q", errb)
	}
	if strings.Contains(errb, "\\u000a") || strings.Contains(errb, "could not all be stopped") {
		t.Errorf("stutter or escape in %q", errb)
	}
	noOutput(t, dir)
}

func TestDumpSurvivorAndListFailure(t *testing.T) {
	injectErr(t, errors.Join(fmt.Errorf("%w: ps: x", probe.ErrListUnavailable), errors.New("probe: containment: survivor 7")))
	dir := t.TempDir()
	code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"))
	if code != 4 {
		t.Fatalf("exit %d stderr %q, want 4", code, errb)
	}
	if n := strings.Count(errb, "refused: containment-unavailable"); n != 1 {
		t.Errorf("%d refused lines in %q", n, errb)
	}
	if !strings.Contains(errb, "process listing unavailable (") || !strings.Contains(errb, "could not all be stopped: probe: containment: survivor 7") {
		t.Errorf("stderr %q", errb)
	}
}

// The legacy fake makes mcpclient fall back to initialize, which starts a second process in the
// same role; both fail the listing, and the role still gets one refusal and one cause line.
func TestDumpRefusedOncePerRole(t *testing.T) {
	injectErr(t, errors.Join(fmt.Errorf("%w: ps: x", probe.ErrListUnavailable)))
	dir := t.TempDir()
	code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("legacy"))
	if code != 4 {
		t.Fatalf("exit %d stderr %q, want 4", code, errb)
	}
	if n := strings.Count(errb, "refused: containment-unavailable"); n != 1 {
		t.Errorf("%d refused lines in %q", n, errb)
	}
	if n := strings.Count(errb, "process listing unavailable ("); n != 1 {
		t.Errorf("%d cause lines in %q", n, errb)
	}
}

// The two procs of one role count the same failure differently ("(3 times)" and none); the role
// still prints one cause line.
func TestDumpCrossProcDedupeIgnoresCount(t *testing.T) {
	old := probeStart
	n := 0
	probeStart = func(ctx context.Context, s probe.Spec) (probeProc, error) {
		p, err := old(ctx, s)
		if err != nil {
			return nil, err
		}
		cause := fmt.Errorf("%w: ps: x", probe.ErrListUnavailable)
		if n++; n == 1 {
			cause = fmt.Errorf("%w (3 times)", cause)
		}
		return errProc{p, errors.Join(cause)}, nil
	}
	t.Cleanup(func() { probeStart = old })
	dir := t.TempDir()
	code, _, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("legacy"))
	if code != 4 || n < 2 {
		t.Fatalf("exit %d with %d procs, stderr %q", code, n, errb)
	}
	if c := strings.Count(errb, "process listing unavailable ("); c != 1 || !strings.Contains(errb, "(ps: x (3 times))") {
		t.Errorf("%d cause lines (want 1, from the first proc) in %q", c, errb)
	}
}

// A forwarded value and control text inside a list cause and a survivor error reach stderr
// redacted and escaped, one labelled line each.
func TestDumpContainmentErrorsRedactedAndEscaped(t *testing.T) {
	const leak = "dsn-value-0123456789"
	bad := leak + "\n\x1b[31m##[error]"
	injectErr(t, errors.Join(
		fmt.Errorf("%w: ps: %s", probe.ErrListUnavailable, bad),
		errors.New("probe: containment: survivor "+bad)))
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
	env := pathEnv(map[string]string{"SERVICE_DSN": leak})
	code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("modern"))
	if code != 4 {
		t.Fatalf("exit %d stderr %q, want 4", code, errb)
	}
	noPiece(t, errb, leak)
	if strings.Contains(errb, "\x1b") {
		t.Errorf("a raw escape reached stderr: %q", errb)
	}
	for _, l := range strings.Split(strings.TrimSuffix(errb, "\n"), "\n") {
		if !strings.HasPrefix(l, "error: ") && !strings.HasPrefix(l, "hint: ") && !strings.HasPrefix(l, "note: ") {
			t.Errorf("line %q does not start with a label: control text was not escaped", l)
		}
	}
	if !strings.Contains(errb, "<redacted:SERVICE_DSN>") {
		t.Errorf("no redaction marker in %q", errb)
	}
}

// ciRepo makes a bare repository whose base commit holds baseFiles and whose HEAD (its child)
// holds the same plus a README, points dump's git reader at it with workdir as the work tree,
// and returns the base SHA.
func ciRepo(t *testing.T, workdir string, baseFiles map[string]gitEntry) string {
	t.Helper()
	repo := bareRepo(t)
	base := commitTree(t, repo, baseFiles)
	head := map[string]gitEntry{"README": yamlOf("x")}
	for k, v := range baseFiles {
		head[k] = v
	}
	commitTree(t, repo, head, base)
	useReader(t, func(workdir string) *gitread.Reader {
		return &gitread.Reader{Dir: workdir, GitDir: repo, WorkTree: workdir}
	})
	return base
}

func TestDumpCI(t *testing.T) {
	ciEnv := pathEnv(map[string]string{"CI": "true", "BASE_ONLY": "base-value", "HEAD_ONLY": "head-value"})
	t.Run("no --base", func(t *testing.T) {
		dir := t.TempDir()
		code, _, errb := dumpIn(t, dir, ciEnv, "--cmd", fakeCmd("modern"))
		if code != 4 || !strings.Contains(errb, "--base") {
			t.Fatalf("exit %d stderr %q, want 4", code, errb)
		}
		noOutput(t, dir)
	})
	t.Run("bad --base", func(t *testing.T) {
		dir := t.TempDir()
		code, _, errb := dumpIn(t, dir, ciEnv, "--cmd", fakeCmd("modern"), "--base", "-x")
		if code != 2 {
			t.Fatalf("exit %d stderr %q, want 2", code, errb)
		}
	})
	t.Run("base config only", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\nenv: [HEAD_ONLY]\n")
		base := ciRepo(t, dir, map[string]gitEntry{"fastassert.yaml": yamlOf("schemaVersion: 1\nenv: [BASE_ONLY]\n")})
		code, _, errb := dumpIn(t, dir, ciEnv, "--cmd", fakeCmd("envtools"), "--base", base)
		if code != 0 {
			t.Fatalf("exit %d stderr %q", code, errb)
		}
		names := toolNames(t, surfaceJSON(t, dir, ".fastassert/surface/default.json"))
		if !hasString(names, "env_BASE_ONLY") || hasString(names, "env_HEAD_ONLY") {
			t.Errorf("tools %v: want the base config's env: only", names)
		}
		if strings.Contains(errb, "HEAD_ONLY") {
			t.Errorf("the head config was read: %q", errb)
		}
	})
	t.Run("sensitive name only in the head config", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\nenv: [BASE_ONLY, API_TOKEN]\n")
		base := ciRepo(t, dir, map[string]gitEntry{"fastassert.yaml": yamlOf("schemaVersion: 1\nenv: [BASE_ONLY]\n")})
		env := pathEnv(map[string]string{"CI": "true", "BASE_ONLY": "base-value", "API_TOKEN": "token-value-123"})
		code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("envtools"), "--base", base)
		if code != 0 {
			t.Fatalf("exit %d stderr %q, want 0: the head config is not read", code, errb)
		}
		if names := toolNames(t, surfaceJSON(t, dir, ".fastassert/surface/default.json")); hasString(names, "env_API_TOKEN") {
			t.Errorf("tools %v: API_TOKEN was forwarded", names)
		}
	})
	t.Run("sensitive name in the base config", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\n")
		base := ciRepo(t, dir, map[string]gitEntry{"fastassert.yaml": yamlOf("schemaVersion: 1\nenv: [API_TOKEN]\n")})
		env := pathEnv(map[string]string{"CI": "true", "API_TOKEN": "token-value-123"})
		code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("modern"), "--base", base)
		if code != 4 || !strings.Contains(errb, "API_TOKEN") || !strings.Contains(errb, "--allow-sensitive-env") {
			t.Fatalf("exit %d stderr %q, want 4 naming API_TOKEN and the flag", code, errb)
		}
		noOutput(t, dir)
	})
	t.Run("base without config", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\nenv: [HEAD_ONLY]\nroles: [viewer]\nci:\n  roleEnv:\n    viewer: {X: y}\n")
		base := ciRepo(t, dir, map[string]gitEntry{"README.md": yamlOf("hello")})
		code, out, errb := dumpIn(t, dir, ciEnv, "--cmd", fakeCmd("envtools"), "--base", base)
		if code != 0 || out != ".fastassert/surface/default.json\n.fastassert/run.json\n" {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, errb)
		}
		if !strings.Contains(errb, "has no fastassert.yaml: nothing is forwarded and only role \"default\" runs") {
			t.Errorf("banner lacks the no-config line: %q", errb)
		}
		// cli#105: CI gets the count line but no next-step hint.
		if !regexp.MustCompile(`\nnote: role "default": (1 tool|\d+ tools), 0 prompts, 0 resources\n$`).MatchString(errb) || strings.Contains(errb, "hint:") {
			t.Errorf("CI stderr: want the count line last and no hint: %q", errb)
		}
		names := toolNames(t, surfaceJSON(t, dir, ".fastassert/surface/default.json"))
		if hasString(names, "env_HEAD_ONLY") || hasString(names, "env_X") {
			t.Errorf("tools %v: the head config was used", names)
		}
	})
}

// The base must be a proper ancestor of HEAD, as audit requires: HEAD itself and a commit off
// HEAD's history are refused with 4 before any server starts.
func TestDumpCIBaseNotAncestor(t *testing.T) {
	cfg := map[string]gitEntry{"fastassert.yaml": yamlOf("schemaVersion: 1\n")}
	repo := bareRepo(t)
	other := commitTree(t, repo, map[string]gitEntry{"OTHER": yamlOf("x")}) // no common history
	base := commitTree(t, repo, cfg)
	head := commitTree(t, repo, map[string]gitEntry{"fastassert.yaml": cfg["fastassert.yaml"], "README": yamlOf("x")}, base)
	useReader(t, func(workdir string) *gitread.Reader {
		return &gitread.Reader{Dir: workdir, GitDir: repo, WorkTree: workdir}
	})
	env := pathEnv(map[string]string{"CI": "true"})
	for _, tc := range []struct{ name, rev, want string }{
		{"HEAD itself", head, "resolves to HEAD itself"},
		{"not an ancestor", other, "is not an ancestor of HEAD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("modern"), "--base", tc.rev)
			if code != 4 || !strings.Contains(errb, tc.want) {
				t.Fatalf("exit %d stderr %q, want 4 and %q", code, errb, tc.want)
			}
			if strings.Contains(errb, "server command") {
				t.Errorf("the banner was printed before the base was refused: %q", errb)
			}
			noOutput(t, dir)
		})
	}
}

// cancelOnClose cancels the dump's root ctx when its Proc is closed, which mcpclient does only
// after the listing has its result: a signal that arrives after the last List.
type cancelOnClose struct {
	probeProc
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.probeProc.Close()
	c.cancel()
	return err
}

func TestDumpSignalAfterLastList(t *testing.T) {
	var cancel context.CancelFunc
	oldCtx := signalContext
	signalContext = func() (context.Context, context.CancelFunc) {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		return ctx, cancel
	}
	oldStart := probeStart
	probeStart = func(ctx context.Context, s probe.Spec) (probeProc, error) {
		p, err := oldStart(ctx, s)
		if err != nil {
			return nil, err
		}
		return cancelOnClose{p, cancel}, nil
	}
	t.Cleanup(func() { signalContext, probeStart = oldCtx, oldStart })
	dir := t.TempDir()
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("modern"))
	if code != 4 || out != "" || !strings.Contains(errb, "stopped by signal") {
		t.Fatalf("exit %d stdout %q stderr %q, want 4 and stopped by signal", code, out, errb)
	}
	noOutput(t, dir)
}

// Notes, error lines and evidence lines go through probe.RedactValues: a forwarded value that
// happens to be a word of a Note is redacted there.
func TestDumpNotesValueRedacted(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
	env := pathEnv(map[string]string{"SERVICE_DSN": "supported"})
	code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("modern"))
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb)
	}
	if !strings.Contains(errb, "prompts: not <redacted:SERVICE_DSN>, capability not declared") {
		t.Errorf("the Note was not value-redacted: %q", errb)
	}
}

// Evidence lines are value-redacted for dump; surface (nil values) prints them unchanged.
func TestReportSurfaceRedactsValues(t *testing.T) {
	f := &surface.File{Role: "default", View: surface.DefaultView, Tools: []any{map[string]any{}},
		Evidence: []surface.Evidence{{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "bad.secret-value-1"}}}
	var a, b bytes.Buffer
	reportSurface(&a, f, map[string]string{"SECRET_NAME": "secret-value-1"})
	reportSurface(&b, f, nil)
	if strings.Contains(a.String(), "secret-value-1") || !strings.Contains(a.String(), `bad.<redacted:SECRET_NAME>`) {
		t.Errorf("with values: %q", a.String())
	}
	if !strings.Contains(b.String(), `"bad.secret-value-1"`) {
		t.Errorf("without values: %q", b.String())
	}
}

// A BuildError that quotes a forwarded value (a duplicate tool name) is value-redacted.
func TestDumpBuildErrorValueRedacted(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
	env := pathEnv(map[string]string{"SERVICE_DSN": "dupvalue12345"})
	code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("dupname", "SERVICE_DSN"))
	if code != 3 || strings.Contains(errb, "dupvalue12345") || !strings.Contains(errb, "<redacted:SERVICE_DSN>") {
		t.Fatalf("exit %d stderr %q, want 3 with the value redacted", code, errb)
	}
	noOutput(t, dir)
}

// leakValue holds a quote, so %q and JSON print it escaped; no 4-byte piece of it occurs in
// dump's own text.
const leakValue = `Qz7"Wk9#Lp2"Rx5!Vb8`

// noPiece fails when s holds v or any 4-byte-or-longer piece of it.
func noPiece(t *testing.T, s, v string) {
	t.Helper()
	for i := 0; i+4 <= len(v); i++ {
		piece := v[i : i+4]
		q := strconv.Quote(piece)
		for _, form := range []string{piece, q[1 : len(q)-1]} { // raw, and as %q prints it (#52)
			if strings.Contains(s, form) {
				t.Errorf("stderr holds %q, a piece of the forwarded value: %q", form, s)
				return
			}
		}
	}
}

// S-1: a server error message (cut by mcpclient to 256 bytes, then %q-quoted) that carries a
// forwarded value with a quote, whole or straddling the cut, leaves no piece of it on stderr.
func TestDumpServerErrorValueRedacted(t *testing.T) {
	for _, tc := range []struct {
		name string
		pad  int
	}{
		{"whole", 10},
		{"straddling the cut", 256 - 9},
		{"cut after 4 bytes", 256 - 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
			env := pathEnv(map[string]string{"SERVICE_DSN": leakValue})
			code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("rpcerr", "SERVICE_DSN", strconv.Itoa(tc.pad)))
			if code != 3 || !strings.Contains(errb, "server answered with error -32000") || !strings.Contains(errb, "<redacted:SERVICE_DSN>") {
				t.Fatalf("exit %d stderr %q, want 3 with the message redacted", code, errb)
			}
			noPiece(t, errb, leakValue)
			noOutput(t, dir)
		})
	}
}

// A short forwarded value inside a known token must not stop the token from being recognised
// in a server's error (cli#21).
func TestDumpValueInsideTokenRedacted(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [MODE]\n")
	env := pathEnv(map[string]string{"MODE": ghToken[:4]})
	code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("plantederr", "0"))
	if code != 3 || !strings.Contains(errb, "<redacted:MODE>") {
		t.Fatalf("exit %d, want 3 and a redacted error", code)
	}
	if strings.Contains(errb, ghToken[4:]) {
		t.Error("the rest of the token was printed")
	}
}

// S-1: a tool named with a forwarded value that holds a quote is skipped with evidence, and the
// D13 refusal stops the run without printing any piece of the value.
func TestDumpQuotedValueInToolNameRefused(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
	env := pathEnv(map[string]string{"SERVICE_DSN": leakValue})
	code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("named", "SERVICE_DSN"))
	if code != 4 || !strings.Contains(errb, "the value of SERVICE_DSN") {
		t.Fatalf("exit %d stderr %q, want the D13 refusal", code, errb)
	}
	noPiece(t, errb, leakValue)
	noOutput(t, dir)
}

// cli#128: an invalid tool name over 189 bytes keeps only its first 189 bytes in
// its evidence key, then "…" and a hash. A forwarded value across that cut leaves its start in
// the key, so D13 still stops the run, and stderr holds no piece of the value. Before cli#128 the
// whole name of up to 256 bytes was kept and D13 found the whole value.
func TestDumpValueCutInLongToolName(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pad, tail int
	}{
		{"195-byte name", 180, 0},
		{"270-byte name", 180, 71},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
			env := pathEnv(map[string]string{"SERVICE_DSN": leakValue})
			code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("named", "SERVICE_DSN", strconv.Itoa(tc.pad), strconv.Itoa(tc.tail)))
			if code != 4 || !strings.Contains(errb, "the value of SERVICE_DSN") {
				t.Fatalf("exit %d stderr %q, want the D13 refusal", code, errb)
			}
			noPiece(t, errb, leakValue)
			noOutput(t, dir)
		})
	}
}

// cli#128: a value wholly past the cut, or with fewer than 4 bytes kept, leaves no
// piece of 4 bytes in the files, so dump writes them.
func TestDumpValuePastTheCutWritten(t *testing.T) {
	for _, pad := range []int{189, 186} {
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
		env := pathEnv(map[string]string{"SERVICE_DSN": leakValue})
		code, _, errb := dumpIn(t, dir, env, "--cmd", fakeCmd("named", "SERVICE_DSN", strconv.Itoa(pad), "0"))
		if code != 0 {
			t.Fatalf("pad %d: exit %d stderr %q, want 0", pad, code, errb)
		}
		noPiece(t, errb, leakValue)
		err := filepath.WalkDir(filepath.Join(dir, ".fastassert"), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p) //nolint:gosec // G304: the test's own temp dir
			noPiece(t, string(b), leakValue)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// cutInKey looks at the end of a mapped key's kept part only: a piece of the value elsewhere in
// it (before a quote) or in its hash is not a cut value.
func TestCutInKey(t *testing.T) {
	const v = "https://secret.example/abcdefgh"
	keyed := func(name string) []surface.Evidence {
		return []surface.Evidence{{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: surface.EvidenceKey(name)}}
	}
	long := strings.Repeat("k", 200)
	for _, c := range []struct {
		what string
		ev   []surface.Evidence
		want bool
	}{
		{"value start at the cut", keyed(strings.Repeat("k", 180) + v), true},
		{"4 bytes at the cut", keyed(strings.Repeat("k", 185) + v), true},
		{"3 bytes at the cut", keyed(strings.Repeat("k", 186) + v), false},
		{"value past the cut", keyed(long + v), false},
		{"value start before a quote, mid-key", keyed(`say "see http" ` + long), false},
		{"an unmapped key", []surface.Evidence{{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "x" + v[:6]}}, false},
	} {
		if got := cutInKey(c.ev, v); got != c.want {
			t.Errorf("%s: cutInKey = %v, want %v", c.what, got, c.want)
		}
	}
	// A value starting with the hash's last bytes is not in the kept part.
	ev := keyed(long)
	if got := cutInKey(ev, ev[0].Key[len(ev[0].Key)-4:]+"rest-of-value"); got {
		t.Error("a value starting with the hash's tail: cutInKey = true, want false")
	}
}

// S-1: D13 names the entry by its key; a key holding the value (with a quote, or cut short) is
// redacted before it is quoted.
func TestFindForwardedRedactsTheKey(t *testing.T) {
	vals := map[string]string{"SERVICE_DSN": leakValue}
	for _, key := range []string{"p-" + leakValue, "p-" + leakValue[:7]} {
		e := map[string]any{"name": key, "description": "uses " + leakValue}
		f := &surface.File{Prompts: []any{e}}
		data, err := canon.Compact(e)
		if err != nil {
			t.Fatal(err)
		}
		name, where, ok := findForwarded(f, data, vals)
		if !ok || name != "SERVICE_DSN" || !strings.HasPrefix(where, `prompt "p-<redacted:SERVICE_DSN>`) {
			t.Fatalf("findForwarded = %q, %q, %v", name, where, ok)
		}
		noPiece(t, where, leakValue)
	}
}

// cli#45 (F1): the surface file escapes a '[' after "##" as \u005b, so D13 must still find a
// forwarded value that holds "##[", or that starts with "[" or "#[" right after "#" characters.
func TestFindForwardedSeesThroughTheEscape(t *testing.T) {
	for _, tc := range []struct{ val, desc string }{
		{"ab##[cdef", "uses ab##[cdef here"},
		{"[secret12", "x ##[secret12"},
		{"#[secret1", "x ##[secret1"},
	} {
		vals := map[string]string{"SERVICE_DSN": tc.val}
		e := map[string]any{"name": "p", "description": tc.desc}
		f := &surface.File{Prompts: []any{e}}
		data, err := canon.Pretty(map[string]any{"prompts": []any{e}}, canon.Order{})
		if err != nil {
			t.Fatal(err)
		}
		name, where, ok := findForwarded(f, data, vals)
		if !ok || name != "SERVICE_DSN" || !strings.HasPrefix(where, `prompt "p"`) {
			t.Errorf("value %q: findForwarded = %q, %q, %v", tc.val, name, where, ok)
		}
	}
}
