package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)

func parseOK(t *testing.T, in string) *Config {
	t.Helper()
	c, err := Parse([]byte(in), now)
	if err != nil {
		t.Fatalf("Parse(%q): %v", in, err)
	}
	return c
}

func parseErr(t *testing.T, in string, substrs ...string) error {
	t.Helper()
	c, err := Parse([]byte(in), now)
	if err == nil {
		t.Fatalf("Parse accepted %q: %+v", in, c)
	}
	for _, s := range substrs {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q lacks %q", err, s)
		}
	}
	return err
}

const v1 = "schemaVersion: 1\n"

func TestParseExample(t *testing.T) {
	got := parseOK(t, string(mustRead(t, "spec-example.yaml")))
	want := &Config{
		SchemaVersion: 1,
		Server:        "packages/files-server",
		Start:         "node dist/server.js",
		Env:           []string{"DATABASE_URL", "LOG_LEVEL"},
		Roles:         []string{"viewer", "admin"},
		Views:         map[string][]string{"viewer": {"repos"}},
		Discovery:     "views",
		IgnoreTools:   []string{"debug_echo"},
		VolatileTools: []string{"list_sessions"},
		Approvers:     []string{"priya-dev", "sec-lead"},
		SensitiveEnv:  nil,
		CI: CI{
			FailOn: "high", Paths: []string{"."}, Build: "npm run build", SARIF: "auto",
			RoleEnv: map[string]map[string]string{"viewer": {"FASTASSERT_ROLE": "viewer"}},
		},
		Suppressions: []Suppression{{
			Rule:     "MCP02.schema.unconstrained-string",
			Location: "viewer/read_file#/inputSchema/properties/path",
			Reason:   "Validated in middleware; see src/auth.ts",
			Expires:  time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC),
		}},
		Overrides: []Override{{Rule: "MCP02.schema.path-unbounded", Severity: "medium",
			Params: map[string]ParamEdit{"path": {Remove: []string{"path"}}}, Reason: "route paths such as health_check_path, not files"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseDefaults(t *testing.T) {
	got := parseOK(t, v1)
	want := &Config{SchemaVersion: 1, CI: CI{FailOn: "high", Paths: []string{"."}, SARIF: "auto"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v want %+v", got, want)
	}
	if !reflect.DeepEqual(got, defaultConfig()) {
		t.Errorf("defaultConfig differs from the parsed defaults: %+v", defaultConfig())
	}
}

func TestParseSchemaVersionSpellings(t *testing.T) {
	for _, in := range []string{"schemaVersion: 1.9\n", "schemaVersion: 0x1\n", "schemaVersion: 01\n", "schemaVersion: 1.0\n", "schemaVersion: \"2\"\n"} {
		_ = parseErr(t, in, "schemaVersion")
	}
	parseOK(t, "schemaVersion: 1\n")
	parseOK(t, "schemaVersion: \"1\"\n") // a quoted "1" is the same text: accepted
}

func TestParseSchemaVersion(t *testing.T) {
	for _, in := range []string{"", "# only a comment\n", "server: a\n", "schemaVersion: 0\n", "schemaVersion: 2\n", "schemaVersion:\n"} {
		_ = parseErr(t, in, "schemaVersion")
	}
}

func TestParseZeroNow(t *testing.T) {
	if _, err := Parse([]byte(v1), time.Time{}); err == nil {
		t.Fatal("zero now accepted")
	}
}

func TestParseTooLarge(t *testing.T) {
	_, err := Parse(make([]byte, MaxBytes+1), now)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestParseStrings(t *testing.T) {
	bad := map[string]string{
		"nul":     "start: \"a\\x00b\"\n",
		"nel":     "start: \"a\\x85b\"\n",
		"rlo":     "start: \"a\\u202Eb\"\n",
		"lrm":     "start: \"a\\u200Eb\"\n",
		"zwsp":    "start: \"a\\u200Bb\"\n",
		"cr":      "start: \"a\\rb\"\n",
		"badutf8": "start: \"a\xffb\"\n",
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			_ = parseErr(t, v1+in)
		})
	}
	// With the path named when validation (not the library) refuses it.
	_ = parseErr(t, v1+"start: \"a\\u202Eb\"\n", "start")
	_ = parseErr(t, v1+"ci:\n  build: \"a\\rb\"\n", "ci.build")
	_ = parseErr(t, v1+"suppressions:\n  - {rule: r, location: v/t, reason: \"a\\u202Eb\", expires: 2026-12-01}\n", "suppressions[0].reason")

	for _, in := range []string{
		"start: |\n  line one\n  line two\n",
		"ci:\n  build: |\n    npm ci\n    npm run build\n",
		"suppressions:\n  - rule: r\n    location: v/t\n    reason: |\n      first\n      second\n    expires: 2026-12-01\n",
		"start: \"a\\tb\"\n",
	} {
		parseOK(t, v1+in)
	}
	_ = parseErr(t, v1+"roles: [\"a\\nb\"]\n", "roles[0]")
	_ = parseErr(t, v1+"env: [\"A\\nB\"]\n", "env[0]")
	_ = parseErr(t, v1+"server: \"a\\nb\"\n", "server")

	err := parseErr(t, v1+"start: \""+strings.Repeat("\\u200B", 30000)+"\"\n")
	if len(err.Error()) > 400 {
		t.Errorf("error is %d bytes", len(err.Error()))
	}
	err = parseErr(t, v1+"start: \""+strings.Repeat("x\\u200B", 30000)+"\"\n")
	if len(err.Error()) > 400 {
		t.Errorf("error is %d bytes", len(err.Error()))
	}
}

func TestParsePaths(t *testing.T) {
	for _, p := range []string{"../x", "/abs", "a/../b", `a\\b`, "./a", "a/", "a//b", ".."} {
		_ = parseErr(t, v1+"server: \""+p+"\"\n", "server")
		_ = parseErr(t, v1+"ci:\n  paths: [\""+p+"\"]\n", "ci.paths[0]")
	}
	_ = parseErr(t, v1+"server: .\n", "server")
	parseOK(t, v1+"server: a/b\nci:\n  paths: [., a/b]\n")
	_ = parseErr(t, v1+"ci:\n  paths: [a, b, a]\n", "ci.paths[2]", "duplicate")
}

func TestParseEnv(t *testing.T) {
	c := parseOK(t, v1+"env: [GITHUB_TOKEN, github_token, MY_AUTH, LOG_LEVEL, GITHUB_TOKEN2]\nci:\n  roleEnv:\n    viewer: {API_SECRET: x, LOG_LEVEL: y}\n    admin: {MY_AUTH: z}\n")
	want := []string{"API_SECRET", "GITHUB_TOKEN", "GITHUB_TOKEN2", "MY_AUTH", "github_token"}
	if !reflect.DeepEqual(c.SensitiveEnv, want) {
		t.Errorf("SensitiveEnv = %v, want %v", c.SensitiveEnv, want)
	}
	_ = parseErr(t, v1+"env: [1BAD]\n", "env[0]")
	_ = parseErr(t, v1+"env: [A, A]\n", "env[1]", "duplicate")
	_ = parseErr(t, v1+"ci:\n  roleEnv:\n    viewer: {\"1BAD\": x}\n", "ci.roleEnv.viewer")
	if got := parseOK(t, v1+"env: [LOG_LEVEL]\n").SensitiveEnv; len(got) != 0 {
		t.Errorf("SensitiveEnv = %v", got)
	}
}

func TestParseRoles(t *testing.T) {
	_ = parseErr(t, v1+"roles: [viewer, Viewer]\n", "roles[1]")
	_ = parseErr(t, v1+"roles: [viewer, viewer]\n", "roles[1]")
	_ = parseErr(t, v1+"roles: [\"a/b\"]\n", "roles[0]")
	_ = parseErr(t, v1+"roles: [con]\n", "roles[0]")
	parseOK(t, v1+"roles: [viewer, admin]\n")
}

func TestParseViewsEmpty(t *testing.T) {
	if c := parseOK(t, v1+"views: {}\n"); c.Views != nil {
		t.Errorf("views: {} should normalise to nil, got %#v", c.Views)
	}
	if c := parseOK(t, v1+"views:\n"); c.Views != nil {
		t.Errorf("views: null should be nil, got %#v", c.Views)
	}
	_ = parseErr(t, v1+"views: {viewer: []}\n", "views.viewer", "list at least one view")
}

func TestParseViewsRoleEnv(t *testing.T) {
	_ = parseErr(t, v1+"roles: [viewer]\nviews:\n  admin: [x]\n", "views", "admin")
	_ = parseErr(t, v1+"roles: [viewer]\nci:\n  roleEnv:\n    admin: {A: b}\n", "ci.roleEnv", "admin")
	parseOK(t, v1+"views:\n  viewer: [x]\n  default: [y]\nci:\n  roleEnv:\n    viewer: {A: b}\n    default: {A: c}\n")
	_ = parseErr(t, v1+"views:\n  viewer: [repos, Repos]\n", "views.viewer[1]")
	_ = parseErr(t, v1+"views:\n  viewer: [\"a b\"]\n", "views.viewer[0]")
	_ = parseErr(t, v1+"views:\n  \"a b\": [x]\n", "views")
	_ = parseErr(t, v1+"ci:\n  roleEnv:\n    \"a b\": {A: b}\n", "ci.roleEnv")
	_ = parseErr(t, v1+"views:\n  viewer: [a]\n  Viewer: [b]\n", "views", "duplicate role")
	_ = parseErr(t, v1+"ci:\n  roleEnv:\n    viewer: {A: b}\n    Viewer: {A: c}\n", "ci.roleEnv", "duplicate role")
}

func TestParseEnums(t *testing.T) {
	_ = parseErr(t, v1+"discovery: bogus\n", "discovery")
	parseOK(t, v1+"discovery: all-enabled\n")
	_ = parseErr(t, v1+"ci:\n  sarif: sometimes\n", "ci.sarif")
	_ = parseErr(t, v1+"ci:\n  failOn: severe\n", "ci.failOn")
	for _, f := range []string{"info", "low", "medium", "high", "critical"} {
		parseOK(t, v1+"ci:\n  failOn: "+f+"\n")
	}
	for _, s := range []string{"auto", "always", "never"} {
		parseOK(t, v1+"ci:\n  sarif: "+s+"\n")
	}
}

func TestParseApprovers(t *testing.T) {
	_ = parseErr(t, v1+"approvers: [org/team]\n", "approvers[0]", "team")
	_ = parseErr(t, v1+"approvers: [-bad]\n", "approvers[0]")
	_ = parseErr(t, v1+"approvers: ["+strings.Repeat("a", 40)+"]\n", "approvers[0]")
	_ = parseErr(t, v1+"approvers: [a--b]\n", "approvers[0]")
	_ = parseErr(t, v1+"approvers: [a, A]\n", "approvers[1]", "duplicate")
	parseOK(t, v1+"approvers: [a-b, "+strings.Repeat("a", 39)+"]\n")
}

func TestParseLists(t *testing.T) {
	_ = parseErr(t, v1+"ignoreTools: [a, a]\n", "ignoreTools[1]")
	_ = parseErr(t, v1+"volatileTools: [\"\"]\n", "volatileTools[0]")
	_ = parseErr(t, v1+"ignoreTools: [\"\"]\n", "ignoreTools[0]")
	parseOK(t, v1+"ignoreTools: [a, A]\nvolatileTools: [b]\n")
	// null is the same as absent
	c := parseOK(t, v1+"roles:\nenv: ~\nci:\n  paths:\n")
	if c.Roles != nil || !reflect.DeepEqual(c.CI.Paths, []string{"."}) {
		t.Errorf("%+v", c)
	}
}

func supp(rule, loc, reason, expires string) string {
	return v1 + "suppressions:\n  - rule: " + rule + "\n    location: \"" + loc + "\"\n    reason: \"" + reason + "\"\n    expires: " + expires + "\n"
}

func TestSuppressionExpires(t *testing.T) {
	day := func(s string) string { return supp("r.x", "viewer/t", "ok", s) }
	parseOK(t, day("2027-05-05")) // today + 180: 2026-11-06 + 180 days
	_ = parseErr(t, day("2027-05-06"), "suppressions[0].expires", "180")
	_ = parseErr(t, day("2027-02-29"), "suppressions[0].expires")
	_ = parseErr(t, day("2027-01-31T10:00:00Z"), "suppressions[0].expires")
	_ = parseErr(t, day("\"2027-01-31 10:00\""), "suppressions[0].expires")
	_ = parseErr(t, day("2027-1-31"), "suppressions[0].expires")
	_ = parseErr(t, day("soon"), "suppressions[0].expires")
	_ = parseErr(t, v1+"suppressions:\n  - {rule: r, location: v/t, reason: ok}\n", "suppressions[0].expires")
	if c := parseOK(t, day("2020-01-01")); c.Suppressions[0].Expires.Year() != 2020 {
		t.Errorf("expired date not kept: %+v", c.Suppressions)
	}
	// Near midnight, the answer is the UTC date, whatever the zone of now.
	for _, tc := range []struct {
		zone *time.Location
		at   time.Time
	}{
		{time.FixedZone("UTC-12", -12*3600), time.Date(2026, 11, 5, 23, 30, 0, 0, time.FixedZone("UTC-12", -12*3600))},
		{time.FixedZone("UTC+14", 14*3600), time.Date(2026, 11, 7, 13, 0, 0, 0, time.FixedZone("UTC+14", 14*3600))},
	} {
		// 2026-11-05 23:30 at UTC-12 is 2026-11-06 11:30 UTC; 2026-11-07 13:00 at UTC+14 is 2026-11-06 23:00 UTC.
		if _, err := Parse([]byte(day("2027-05-05")), tc.at); err != nil {
			t.Errorf("%s: %v", tc.zone, err)
		}
		if _, err := Parse([]byte(day("2027-05-06")), tc.at); err == nil {
			t.Errorf("%s: +181 accepted", tc.zone)
		}
	}
	// 2026-11-06 23:59 UTC+14 is 2026-11-06 09:59 UTC (still the 6th): +180 is the 5th of May.
	late := time.Date(2026, 11, 6, 23, 59, 0, 0, time.FixedZone("UTC+14", 14*3600))
	if _, err := Parse([]byte(day("2027-05-05")), late); err != nil {
		t.Error(err)
	}
}

func TestSuppressionFields(t *testing.T) {
	ok := func(rule, loc, reason string) string { return supp(rule, loc, reason, "2026-12-01") }
	cases := []struct{ name, in, want string }{
		{"blank reason", ok("r", "v/t", "   "), "suppressions[0].reason"},
		{"empty reason", ok("r", "v/t", ""), "suppressions[0].reason"},
		{"empty rule", ok("", "v/t", "x"), "suppressions[0].rule"},
		{"rule space", ok("a b", "v/t", "x"), "suppressions[0].rule"},
		{"no slash", ok("r", "viewer", "x"), "suppressions[0].location"},
		{"empty tool", ok("r", "viewer/", "x"), "suppressions[0].location"},
		{"empty tool ptr", ok("r", "viewer/#/a", "x"), "suppressions[0].location"},
		{"empty pointer", ok("r", "viewer/t#", "x"), "suppressions[0].location"},
		{"pointer no slash", ok("r", "viewer/t#a", "x"), "suppressions[0].location"},
		{"explicit default", ok("r", "viewer@default/x", "x"), "default"},
		{"trailing space", ok("r", "viewer/x ", "x"), "suppressions[0].location"},
		{"leading space", ok("r", " viewer/x", "x"), "suppressions[0].location"},
		{"empty role", ok("r", "/x", "x"), "suppressions[0].location"},
		{"empty view", ok("r", "viewer@/x", "x"), "suppressions[0].location"},
		{"bad view", ok("r", "viewer@a b/x", "x"), "suppressions[0].location"},
		{"undeclared role", "roles: [admin]\n" + ok("r", "viewer/x", "x")[len(v1):], "suppressions[0].location"},
		{"duplicate", v1 + "suppressions:\n  - {rule: r, location: v/t, reason: a, expires: 2026-12-01}\n  - {rule: r, location: v/t, reason: b, expires: 2026-12-02}\n", "suppressions[1]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			if !strings.HasPrefix(in, "schemaVersion") {
				in = v1 + in
			}
			_ = parseErr(t, in, tc.want)
		})
	}
	for _, loc := range []string{"viewer/t", "viewer@repos/t", "viewer/t#/a/b", "viewer/a/b#/c"} {
		parseOK(t, ok("MCP02.schema.x", loc, "fine"))
	}
	// Same rule at different locations is fine.
	parseOK(t, v1+"suppressions:\n  - {rule: r, location: v/t, reason: a, expires: 2026-12-01}\n  - {rule: r, location: v/u, reason: b, expires: 2026-12-01}\n")
}

func TestSuppressionUnsuppressible(t *testing.T) {
	for _, r := range []string{"GATE.config-loosened", "GATE.anything", "SURFACE.cross-check-failed", "SURFACE.cross-check-x", "SURFACE.discovery-introduced"} {
		_ = parseErr(t, supp(r, "viewer/t", "x", "2026-12-01"), "suppressions[0].rule", "cannot be suppressed")
	}
	parseOK(t, supp("SURFACE.discovery-introduced2", "viewer/t", "x", "2026-12-01"))
	parseOK(t, supp("SURFACE.progressive-discovery", "viewer/t", "x", "2026-12-01"))
}

func TestParseFirstErrorOnly(t *testing.T) {
	err := parseErr(t, v1+"server: ../x\ndiscovery: bogus\n", "server")
	if strings.Contains(err.Error(), "discovery") {
		t.Errorf("more than the first error: %v", err)
	}
	var ce *Error
	if !errors.As(err, &ce) || ce.Path != "server" {
		t.Errorf("not a *Error for server: %#v", err)
	}
}

func TestParseDecodeErrorPassesThrough(t *testing.T) {
	_ = parseErr(t, "schemaVersion: 1\nbogus: 1\n", "fastassert.yaml:2")
}

func TestParseKeysAreQuoted(t *testing.T) {
	for _, in := range []string{
		v1 + "views:\n  \"a\\u202Eb\": [x]\n",
		v1 + "ci:\n  roleEnv:\n    \"a\\u202Eb\": {A: b}\n",
		v1 + "ci:\n  roleEnv:\n    viewer: {\"A\\u202EB\": b}\n",
	} {
		err := parseErr(t, in)
		for _, r := range err.Error() {
			if r > 0x7e || r < 0x20 {
				t.Errorf("non-printable-ASCII %U in %q", r, err)
			}
		}
	}
}

func TestParseApproverLength(t *testing.T) {
	_ = parseErr(t, v1+"approvers: ["+strings.Repeat("a-", 30)+"a]\n", "approvers[0]")
	_ = parseErr(t, v1+"approvers: ["+strings.Repeat("a", 40)+"]\n", "approvers[0]")
	parseOK(t, v1+"approvers: ["+strings.Repeat("a", 39)+"]\n")
}

// TestSuppressPaginationRefused (cli#19): an incomplete listing means an incomplete lock; the fix
// is in the server, so no suppression may name it (a "viewer/tools" location would otherwise be
// accepted and never match the finding's pointer).
func TestSuppressPaginationRefused(t *testing.T) {
	_ = parseErr(t, supp("SURFACE.pagination-unbounded", "viewer/tools", "x", "2026-12-01"), "suppressions[0].rule", "cannot be suppressed")
}

// TestSuppressRoleRemovedRefused (cli#55): the gate sets the exit for a removed role, so a
// suppression of MCP02.roles.role-removed could only hide the line; no suppression may name it.
func TestSuppressRoleRemovedRefused(t *testing.T) {
	_ = parseErr(t, supp("MCP02.roles.role-removed", "admin/x", "x", "2026-12-01"), "suppressions[0].rule", "cannot be suppressed")
	_ = parseErr(t, supp("MCP02.roles.role-removed", "admin", "x", "2026-12-01"), "suppressions[0]")
	parseOK(t, supp("MCP02.roles.gained-visibility", "viewer/t", "x", "2026-12-01"))
}

// TestSuppressible: Suppressible is true exactly for the rules a suppression may name, the
// rules Parse accepts in suppressions[].rule.
func TestSuppressible(t *testing.T) {
	for _, c := range []struct {
		rule string
		want bool
	}{
		{"MCP02.schema.unconstrained-string", true},
		{"SURFACE.progressive-discovery", true},
		{"MCP02.roles.destructive-visible-low", true},
		{"GATE.config-loosened", false},
		{"SURFACE.cross-check-mismatch", false},
		{"SURFACE.discovery-introduced", false},
		{"SURFACE.pagination-unbounded", false},
		{"MCP02.roles.role-removed", false},
	} {
		if got := Suppressible(c.rule); got != c.want {
			t.Errorf("Suppressible(%q) = %v, want %v", c.rule, got, c.want)
		}
		y := "schemaVersion: 1\nsuppressions:\n  - rule: " + c.rule + "\n    location: viewer/t\n    reason: r\n    expires: 2026-12-01\n"
		_, err := Parse([]byte(y), time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC))
		if (err == nil) != c.want {
			t.Errorf("%s: Parse error %v, want accepted = %v", c.rule, err, c.want)
		}
	}
}
