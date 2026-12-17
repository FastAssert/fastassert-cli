package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func dg(v string) string {
	h := sha256.Sum256([]byte(v))
	return "sha256:" + hex.EncodeToString(h[:])
}

func cmpChanges(t *testing.T, got, want []Change) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("changes differ\n got: %+v\nwant: %+v", got, want)
	}
}

func TestCompareTable(t *testing.T) {
	const rolesVA = "roles: [viewer, admin]\n"
	tests := []struct {
		name       string
		base, head string
		want       []Change
	}{
		// ci.failOn
		{"failOn lowered tightens", "ci: {failOn: high}", "ci: {failOn: medium}",
			[]Change{{Key: "ci.failOn", Old: "high", New: "medium"}}},
		{"failOn lowered from default", "", "ci: {failOn: info}",
			[]Change{{Key: "ci.failOn", Old: "high", New: "info"}}},
		{"failOn raised loosens", "ci: {failOn: high}", "ci: {failOn: critical}",
			[]Change{{Key: "ci.failOn", Old: "high", New: "critical", Loosens: true}}},
		// roles
		{"role added tightens", "roles: [viewer]", "roles: [viewer, admin]",
			[]Change{{Key: "roles", Item: "admin", New: "admin"}}},
		{"role inserted in the middle tightens", "roles: [viewer, admin]", "roles: [viewer, editor, admin]",
			[]Change{{Key: "roles", Item: "editor", New: "editor"}}},
		{"first roles tighten", "", "roles: [viewer]",
			[]Change{{Key: "roles", Item: "viewer", New: "viewer"}}},
		{"role removed loosens", "roles: [viewer, admin]", "roles: [viewer]",
			[]Change{{Key: "roles", Item: "admin", Old: "admin", Loosens: true}}},
		// views
		{"view added to declared views tightens", rolesVA + "views: {viewer: [repos]}", rolesVA + "views: {viewer: [repos, issues]}",
			[]Change{{Key: "views.viewer", Item: "issues", New: "issues"}}},
		{"view for a new role added to declared views tightens", rolesVA + "views: {viewer: [repos]}", rolesVA + "views: {viewer: [repos], admin: [ops]}",
			[]Change{{Key: "views.admin", Item: "ops", New: "ops"}}},
		{"view removed loosens", rolesVA + "views: {viewer: [repos, issues]}", rolesVA + "views: {viewer: [repos]}",
			[]Change{{Key: "views.viewer", Item: "issues", Old: "issues", Loosens: true}}},
		{"last view removed loosens", rolesVA + "views: {viewer: [repos]}", rolesVA,
			[]Change{{Key: "views.viewer", Item: "repos", Old: "repos", Loosens: true}}},
		{"first views declaration loosens", rolesVA, rolesVA + "views: {viewer: [repos]}",
			[]Change{
				{Key: "views", New: "declared", Loosens: true},
				{Key: "views.viewer", Item: "repos", New: "repos", Loosens: true},
			}},
		{"views: {} then first views declaration loosens", rolesVA + "views: {}", rolesVA + "views: {viewer: [repos]}",
			[]Change{
				{Key: "views", New: "declared", Loosens: true},
				{Key: "views.viewer", Item: "repos", New: "repos", Loosens: true},
			}},
		// ci.paths
		{"path added tightens", "ci: {paths: [.]}", "ci: {paths: [., sub]}",
			[]Change{{Key: "ci.paths", Item: "sub", New: "sub"}}},
		{"path removed loosens", "ci: {paths: [., sub]}", "ci: {paths: [.]}",
			[]Change{{Key: "ci.paths", Item: "sub", Old: "sub", Loosens: true}}},
		// env, ignoreTools, volatileTools
		{"env removed tightens", "env: [A, B]", "env: [A]",
			[]Change{{Key: "env", Item: "B", Old: "B"}}},
		{"env added loosens", "env: [A]", "env: [A, B]",
			[]Change{{Key: "env", Item: "B", New: "B", Loosens: true}}},
		{"ignoreTools removed tightens", "ignoreTools: [x, y]", "ignoreTools: [y]",
			[]Change{{Key: "ignoreTools", Item: "x", Old: "x"}}},
		{"ignoreTools added loosens", "", "ignoreTools: [x]",
			[]Change{{Key: "ignoreTools", Item: "x", New: "x", Loosens: true}}},
		{"volatileTools removed tightens", "volatileTools: [x]", "",
			[]Change{{Key: "volatileTools", Item: "x", Old: "x"}}},
		{"volatileTools added loosens", "", "volatileTools: [x]",
			[]Change{{Key: "volatileTools", Item: "x", New: "x", Loosens: true}}},
		// approvers
		{"approver removed while one remains tightens", "approvers: [alice, bob]", "approvers: [alice]",
			[]Change{{Key: "approvers", Item: "bob", Old: "bob"}}},
		{"approver added loosens", "approvers: [alice]", "approvers: [alice, bob]",
			[]Change{{Key: "approvers", Item: "bob", New: "bob", Loosens: true}}},
		{"last approver removed loosens", "approvers: [alice]", "",
			[]Change{{Key: "approvers", Item: "alice", Old: "alice", Loosens: true}}},
		{"all approvers removed loosens each", "approvers: [alice, bob]", "",
			[]Change{
				{Key: "approvers", Item: "alice", Old: "alice", Loosens: true},
				{Key: "approvers", Item: "bob", Old: "bob", Loosens: true},
			}},
		{"approvers replaced loosens the add", "approvers: [alice]", "approvers: [bob]",
			[]Change{
				{Key: "approvers", Item: "alice", Old: "alice"},
				{Key: "approvers", Item: "bob", New: "bob", Loosens: true},
			}},
		// ci.requireVerified
		{"requireVerified on tightens", "", "ci: {requireVerified: true}",
			[]Change{{Key: "ci.requireVerified", Old: "false", New: "true"}}},
		{"requireVerified off loosens", "ci: {requireVerified: true}", "",
			[]Change{{Key: "ci.requireVerified", Old: "true", New: "false", Loosens: true}}},
		// ci.sarif
		{"sarif never to auto tightens", "ci: {sarif: never}", "ci: {sarif: auto}",
			[]Change{{Key: "ci.sarif", Old: "never", New: "auto"}}},
		{"sarif auto to always tightens", "", "ci: {sarif: always}",
			[]Change{{Key: "ci.sarif", Old: "auto", New: "always"}}},
		{"sarif always to auto loosens", "ci: {sarif: always}", "",
			[]Change{{Key: "ci.sarif", Old: "always", New: "auto", Loosens: true}}},
		{"sarif auto to never loosens", "", "ci: {sarif: never}",
			[]Change{{Key: "ci.sarif", Old: "auto", New: "never", Loosens: true}}},
		// discovery
		{"discovery unset tightens", "discovery: views", "",
			[]Change{{Key: "discovery", Old: "views"}}},
		{"discovery set loosens", "", "discovery: all-enabled",
			[]Change{{Key: "discovery", New: "all-enabled", Loosens: true}}},
		{"discovery switched loosens", "discovery: views", "discovery: all-enabled",
			[]Change{{Key: "discovery", Old: "views", New: "all-enabled", Loosens: true}}},
		// scalars with no tightening
		{"server changed loosens", "server: a", "server: b",
			[]Change{{Key: "server", Old: "a", New: "b", Loosens: true}}},
		{"start changed loosens", "start: node a.js", "start: node b.js",
			[]Change{{Key: "start", Old: "node a.js", New: "node b.js", Loosens: true}}},
		{"build changed loosens", "ci: {build: make}", "ci: {build: make all}",
			[]Change{{Key: "ci.build", Old: "make", New: "make all", Loosens: true}}},
		// roleEnv: digests only (H3)
		{"roleEnv var added", rolesVA, rolesVA + "ci: {roleEnv: {viewer: {A: s3cret}}}",
			[]Change{{Key: "ci.roleEnv.viewer", Item: "A", New: dg("s3cret"), Loosens: true}}},
		{"roleEnv var removed", rolesVA + "ci: {roleEnv: {viewer: {A: s3cret}}}", rolesVA,
			[]Change{{Key: "ci.roleEnv.viewer", Item: "A", Old: dg("s3cret"), Loosens: true}}},
		{"roleEnv value changed", rolesVA + "ci: {roleEnv: {viewer: {A: s3cret}}}", rolesVA + "ci: {roleEnv: {viewer: {A: other-value}}}",
			[]Change{{Key: "ci.roleEnv.viewer", Item: "A", Old: dg("s3cret"), New: dg("other-value"), Loosens: true}}},
		{"roleEnv whole role added is one change per variable", rolesVA, rolesVA + "ci: {roleEnv: {admin: {A: s3cret, B: s3cret}}}",
			[]Change{
				{Key: "ci.roleEnv.admin", Item: "A", New: dg("s3cret"), Loosens: true},
				{Key: "ci.roleEnv.admin", Item: "B", New: dg("s3cret"), Loosens: true},
			}},
		// suppressions
		{"suppression added loosens", "", suppYAML("2027-01-31", "ok"),
			[]Change{{Key: "suppressions", Item: suppKey, New: "2027-01-31", Loosens: true}}},
		{"suppression removed tightens", suppYAML("2027-01-31", "ok"), "",
			[]Change{{Key: "suppressions", Item: suppKey, Old: "2027-01-31"}}},
		{"expires moved earlier loosens", suppYAML("2027-01-31", "ok"), suppYAML("2027-01-15", "ok"),
			[]Change{{Key: "suppressions", Item: suppKey, Old: "2027-01-31", New: "2027-01-15", Loosens: true}}},
		{"expires moved later loosens", suppYAML("2027-01-15", "ok"), suppYAML("2027-01-31", "ok"),
			[]Change{{Key: "suppressions", Item: suppKey, Old: "2027-01-15", New: "2027-01-31", Loosens: true}}},
		{"reason only is neutral", suppYAML("2027-01-31", "ok"), suppYAML("2027-01-31", "better reason"),
			[]Change{{Key: "suppressions", Item: suppKey, New: "reason changed"}}},
		{"reason and expires loosens", suppYAML("2027-01-31", "ok"), suppYAML("2027-01-15", "other"),
			[]Change{{Key: "suppressions", Item: suppKey, Old: "2027-01-31", New: "2027-01-15", Loosens: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := parseOK(t, v1+tt.base)
			head := parseOK(t, v1+tt.head)
			cmpChanges(t, Compare(base, head), tt.want)
		})
	}
}

const suppKey = "MCP02.schema.unconstrained-string viewer/read_file"

func suppYAML(expires, reason string) string {
	return fmt.Sprintf("suppressions:\n  - rule: MCP02.schema.unconstrained-string\n    location: viewer/read_file\n    reason: %q\n    expires: %s\n", reason, expires)
}

func TestCompareRoleEnvHidesValues(t *testing.T) {
	const roles = "roles: [viewer]\n"
	base := parseOK(t, v1+roles+"ci: {roleEnv: {viewer: {A: s3cret}}}")
	head := parseOK(t, v1+roles+"ci: {roleEnv: {viewer: {A: other-value, B: third-value}}}")
	got := fmt.Sprintf("%+v", Compare(base, head))
	for _, v := range []string{"s3cret", "other-value", "third-value"} {
		if strings.Contains(got, v) {
			t.Errorf("a roleEnv value leaked into the changes: %s", got)
		}
	}
	if dg("s3cret") != "sha256:1ec1c26b50d5d3c58d9583181af8076655fe00756bf7285940ba3670f99fcba0" {
		t.Error("the digest format changed")
	}
}

func TestCompareSelfEmpty(t *testing.T) {
	c := parseOK(t, string(mustRead(t, "spec-example.yaml")))
	if got := Compare(c, c); len(got) != 0 {
		t.Errorf("Compare(c, c) = %+v", got)
	}
	d := parseOK(t, string(mustRead(t, "spec-example.yaml")))
	if got := Compare(c, d); len(got) != 0 {
		t.Errorf("Compare of equal parses = %+v", got)
	}
	if got := Compare(nil, nil); len(got) != 0 {
		t.Errorf("Compare(nil, nil) = %+v", got)
	}
}

func TestCompareNilBase(t *testing.T) {
	head := parseOK(t, string(mustRead(t, "spec-example.yaml")))
	const supKey = "MCP02.schema.unconstrained-string viewer/read_file#/inputSchema/properties/path"
	want := []Change{
		{Key: "approvers", Item: "priya-dev", New: "priya-dev", Loosens: true},
		{Key: "approvers", Item: "sec-lead", New: "sec-lead", Loosens: true},
		{Key: "ci.build", New: "npm run build", Loosens: true},
		{Key: "ci.roleEnv.viewer", Item: "FASTASSERT_ROLE", New: dg("viewer"), Loosens: true},
		{Key: "discovery", New: "views", Loosens: true},
		{Key: "env", Item: "DATABASE_URL", New: "DATABASE_URL", Loosens: true},
		{Key: "env", Item: "LOG_LEVEL", New: "LOG_LEVEL", Loosens: true},
		{Key: "ignoreTools", Item: "debug_echo", New: "debug_echo", Loosens: true},
		{Key: "overrides", Item: "MCP02.schema.path-unbounded", Old: "none", New: "medium", Loosens: true},
		{Key: "overrides", Item: "MCP02.schema.path-unbounded params.path.remove path", New: "path", Loosens: true},
		{Key: "roles", Item: "admin", New: "admin"},
		{Key: "roles", Item: "viewer", New: "viewer"},
		{Key: "server", New: "packages/files-server", Loosens: true},
		{Key: "start", New: "node dist/server.js", Loosens: true},
		{Key: "suppressions", Item: supKey, New: "2027-01-31", Loosens: true},
		{Key: "views", New: "declared", Loosens: true},
		{Key: "views.viewer", Item: "repos", New: "repos", Loosens: true},
		{Key: "volatileTools", Item: "list_sessions", New: "list_sessions", Loosens: true},
	}
	cmpChanges(t, Compare(nil, head), want)

	// Same result as an explicit default base.
	cmpChanges(t, Compare(defaultConfig(), head), want)

	// Reverse: removing everything. Only the closed-list removals tighten.
	rev := Compare(head, nil)
	for _, c := range rev {
		switch c.Key {
		case "env", "ignoreTools", "volatileTools", "suppressions", "discovery":
			if c.Loosens {
				t.Errorf("removal should tighten: %+v", c)
			}
		case "approvers":
			if !c.Loosens {
				t.Errorf("removing every approver should loosen: %+v", c)
			}
		case "overrides": // dropping the cap tightens; dropping a word edit loosens (B25)
			if c.Loosens != strings.Contains(c.Item, " params.") {
				t.Errorf("override removal: %+v", c)
			}
		}
	}
	if len(rev) == 0 {
		t.Error("expected changes")
	}
}

func TestCompareDefaultsEqual(t *testing.T) {
	a := parseOK(t, v1)
	b := parseOK(t, v1+"ci: {failOn: high, paths: [.], sarif: auto, requireVerified: false}")
	if got := Compare(a, b); len(got) != 0 {
		t.Errorf("absent vs explicit defaults: %+v", got)
	}
	if got := Compare(nil, a); len(got) != 0 {
		t.Errorf("nil vs parsed defaults: %+v", got)
	}
	if got := Compare(b, nil); len(got) != 0 {
		t.Errorf("explicit defaults vs nil: %+v", got)
	}
}

// TestCompareBypasses pins Review focus 5: each way to weaken the gate through the config is
// refused at parse time or comes out Loosens: true.
func TestCompareBypasses(t *testing.T) {
	_ = parseErr(t, v1+"suppressions:\n  - rule: GATE.config-loosened\n    location: viewer/x\n    reason: r\n    expires: 2027-01-31\n", "cannot be suppressed")

	tests := []struct {
		name       string
		base, head string
	}{
		{"ignoreTools and volatileTools together", "", "ignoreTools: [a]\nvolatileTools: [b]"},
		{"last approver removed", "approvers: [alice]", ""},
		{"roles reordered", "roles: [viewer, admin]", "roles: [admin, viewer]"},
		{"first views declared", "roles: [viewer]", "roles: [viewer]\nviews: {viewer: [repos]}"},
		{"roleEnv value changed", "roles: [viewer]\nci: {roleEnv: {viewer: {A: x}}}", "roles: [viewer]\nci: {roleEnv: {viewer: {A: y}}}"},
		{"failOn raised", "", "ci: {failOn: critical}"},
		{"sarif never", "", "ci: {sarif: never}"},
		{"requireVerified turned off", "ci: {requireVerified: true}", ""},
		{"path removed", "ci: {paths: [., sub]}", ""},
		{"expiry pushed out", suppYAML("2027-01-15", "ok"), suppYAML("2027-01-31", "ok")},
		{"role removed", "roles: [viewer, admin]", "roles: [viewer]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Compare(parseOK(t, v1+tt.base), parseOK(t, v1+tt.head))
			if !slices.ContainsFunc(got, func(c Change) bool { return c.Loosens }) {
				t.Errorf("no loosening change: %+v", got)
			}
		})
	}
}

func TestCompareOrder(t *testing.T) {
	base := parseOK(t, v1+"roles: [a, b]\nenv: [Z]\nci: {paths: [x, y]}\napprovers: [al]")
	head := parseOK(t, v1+"roles: [b, a, c]\nenv: [A, B, C]\nignoreTools: [t2, t1]\nci: {failOn: low, sarif: always, paths: [., y]}\ndiscovery: views\nserver: s\nstart: go\napprovers: [al, bo, cy]")
	got := Compare(base, head)
	if len(got) < 10 {
		t.Fatalf("too few changes to test order: %+v", got)
	}
	for i := 1; i < len(got); i++ {
		a, b := got[i-1], got[i]
		ka := [4]string{a.Key, a.Item, a.Old, a.New}
		kb := [4]string{b.Key, b.Item, b.Old, b.New}
		if slices.Compare(ka[:], kb[:]) >= 0 {
			t.Errorf("out of order at %d: %+v then %+v", i, a, b)
		}
	}
	for range 20 { // map iteration order must not leak
		cmpChanges(t, Compare(base, head), got)
	}
}

func TestCompareRolesMixed(t *testing.T) {
	tests := []struct {
		name       string
		base, head string
		want       []Change
	}{
		{"reorder plus add", "roles: [viewer, admin]", "roles: [admin, viewer, ops]",
			[]Change{
				{Key: "roles", Old: "viewer,admin", New: "admin,viewer,ops", Loosens: true},
				{Key: "roles", Item: "ops", New: "ops"},
			}},
		{"append is only an add", "roles: [viewer]", "roles: [viewer, admin]",
			[]Change{{Key: "roles", Item: "admin", New: "admin"}}},
		{"insert is only an add", "roles: [viewer, admin]", "roles: [viewer, editor, admin]",
			[]Change{{Key: "roles", Item: "editor", New: "editor"}}},
		{"reorder only", "roles: [viewer, admin]", "roles: [admin, viewer]",
			[]Change{{Key: "roles", Old: "viewer,admin", New: "admin,viewer", Loosens: true}}},
		{"pure remove has no reorder", "roles: [viewer, admin]", "roles: [viewer]",
			[]Change{{Key: "roles", Item: "admin", Old: "admin", Loosens: true}}},
		{"remove the lower role has no reorder", "roles: [viewer, admin]", "roles: [admin]",
			[]Change{{Key: "roles", Item: "viewer", Old: "viewer", Loosens: true}}},
		{"remove plus reorder of the rest", "roles: [a, b, c]", "roles: [c, b]",
			[]Change{
				{Key: "roles", Old: "a,b,c", New: "c,b", Loosens: true},
				{Key: "roles", Item: "a", Old: "a", Loosens: true},
			}},
		{"reorder plus remove", "roles: [a, b, c]", "roles: [c, a]",
			[]Change{
				{Key: "roles", Old: "a,b,c", New: "c,a", Loosens: true},
				{Key: "roles", Item: "b", Old: "b", Loosens: true},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmpChanges(t, Compare(parseOK(t, v1+tt.base), parseOK(t, v1+tt.head)), tt.want)
		})
	}
}
