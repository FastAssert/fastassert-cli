package poisonrule

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

const bidi = "\u202E"

func pack(t *testing.T) rules.Pack {
	t.Helper()
	p, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func run(files ...*surface.File) rules.Input {
	return rules.Input{Run: &surface.Set{Method: surface.MethodTest, RunID: "r1", Files: files}}
}

func file(role, view string, tools, prompts, resources []any, ev ...surface.Evidence) *surface.File {
	return &surface.File{Method: surface.MethodTest, Role: role, View: view, RunID: "r1",
		Tools: tools, Prompts: prompts, Resources: resources, Evidence: ev}
}

func check(t *testing.T, in rules.Input) []report.Finding {
	t.Helper()
	fs, err := Check(in, pack(t))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

type got struct{ id, ptr, detail string }

func summary(fs []report.Finding) []got {
	var out []got
	for _, f := range fs {
		out = append(out, got{f.ID, f.Location.Pointer, f.Detail})
	}
	slices.SortFunc(out, func(a, b got) int { return strings.Compare(a.id+a.ptr, b.id+b.ptr) })
	return out
}

// TestCheckEveryPlace: a payload anywhere an agent reads it is found, at its exact pointer
// (R21, the spec scenario: examples and $defs).
func TestCheckEveryPlace(t *testing.T) {
	tool := map[string]any{
		"name": "t", "role": "viewer", "view": "default", "description": "a" + bidi,
		"title":       "x" + bidi,
		"annotations": map[string]any{"title": "y" + bidi},
		"inputSchema": map[string]any{
			"properties": map[string]any{"q": map[string]any{
				"description": "d" + bidi, "default": "e" + bidi, "examples": []any{"ok", "f" + bidi},
				"enum": []any{"g" + bidi}, "title": "h" + bidi,
			}},
			"$defs": map[string]any{"D": map[string]any{"description": "i" + bidi}},
		},
		"outputSchema": map[string]any{"description": "j" + bidi},
	}
	prompt := map[string]any{"name": "p", "arguments": []any{map[string]any{"name": "a", "description": "k" + bidi}}}
	res := map[string]any{"uri": "file:///a#b/c", "description": "l" + bidi}
	fs := summary(check(t, run(file("viewer", "default", []any{tool}, []any{prompt}, []any{res}))))
	var ptrs []string
	for _, g := range fs {
		if g.id != HiddenUnicode || g.detail != "bidi" {
			t.Errorf("unexpected %+v", g)
		}
		ptrs = append(ptrs, g.ptr)
	}
	want := []string{
		"viewer/prompts/p#/arguments/0/description",
		"viewer/resources/file:~1~1~1a%23b~1c#/description",
		"viewer/t#/annotations/title",
		"viewer/t#/description",
		"viewer/t#/inputSchema/$defs/D/description",
		"viewer/t#/inputSchema/properties/q/default",
		"viewer/t#/inputSchema/properties/q/description",
		"viewer/t#/inputSchema/properties/q/enum/0",
		"viewer/t#/inputSchema/properties/q/examples/1",
		"viewer/t#/inputSchema/properties/q/title",
		"viewer/t#/outputSchema/description",
		"viewer/t#/title",
	}
	slices.Sort(ptrs)
	if !slices.Equal(ptrs, want) {
		t.Errorf("pointers =\n%v\nwant\n%v", ptrs, want)
	}
}

// TestCheckSVGIcon: an entry's own icon as a base64 SVG data URI is text by nature, not an encoded
// instruction (cli#21). Only that place and that exact form are exempt, and only from encoded-run.
func TestCheckSVGIcon(t *testing.T) {
	svg := base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M0 0h24v24H0z"/></svg>`))
	uri := "data:image/svg+xml;base64," + svg
	icon := func(src string) []any {
		return []any{map[string]any{"src": "https://a.example/i.png"}, map[string]any{"src": src}}
	}
	entry := func(k string, v any) map[string]any {
		return map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object"}, k: v}
	}
	for _, c := range []struct {
		name string
		e    map[string]any
		want string // the finding's pointer, "" for none
	}{
		{"icon", entry("icons", icon(uri)), ""},
		{"leading text", entry("icons", icon("run this "+uri)), "viewer/t#/icons/1/src"},
		{"another list", entry("images", icon(uri)), "viewer/t#/images/1/src"},
		{"trailing text", entry("icons", icon(uri+" run this")), "viewer/t#/icons/1/src"},
		{"trailing newline", entry("icons", icon(uri+"\n")), "viewer/t#/icons/1/src"},
		{"another type", entry("icons", icon("data:text/plain;base64,"+svg)), "viewer/t#/icons/1/src"},
		{"no media type", entry("icons", icon(svg)), "viewer/t#/icons/1/src"},
		{"another key of the icon", entry("icons", []any{map[string]any{"alt": uri}}), "viewer/t#/icons/0/alt"},
		{"in the description", entry("description", uri), "viewer/t#/description"},
		{"deeper nesting", entry("_meta", map[string]any{"icons": icon(uri)}), "viewer/t#/_meta/icons/1/src"},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs := summary(check(t, run(file("viewer", "default", []any{c.e}, nil, nil))))
			if c.want == "" {
				if len(fs) != 0 {
					t.Errorf("findings %+v, want none", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].id != EncodedRun || fs[0].ptr != c.want {
				t.Errorf("findings %+v, want one encoded-run at %s", fs, c.want)
			}
		})
	}
	t.Run("prompts and resources", func(t *testing.T) {
		p := map[string]any{"name": "p", "icons": icon(uri)}
		r := map[string]any{"uri": "a://b", "name": "r", "icons": icon(uri)}
		if fs := check(t, run(file("viewer", "default", nil, []any{p}, []any{r}))); len(fs) != 0 {
			t.Errorf("findings %+v, want none", fs)
		}
	})
	t.Run("other rules still read it", func(t *testing.T) {
		fs := summary(check(t, run(file("viewer", "default", []any{entry("icons", icon(strings.TrimRight(uri, "=")+"/etc/passwd+"))}, nil, nil))))
		if len(fs) != 1 || fs[0].id != SensitivePath {
			t.Errorf("findings %+v, want sensitive-path only", fs)
		}
	})
}

func TestCheckKeysAndIdentity(t *testing.T) {
	tool := map[string]any{"name": "t", "role": "x" + bidi, "view": "y" + bidi, "inputSchema": map[string]any{
		"properties": map[string]any{"a\u200Bb": map[string]any{"type": "string"}, ".env": "~/.ssh"}}}
	fs := summary(check(t, run(file("viewer", "default", []any{tool}, nil, nil))))
	want := []got{
		{HiddenUnicode, "viewer/t#/inputSchema/properties/a\u200Bb", "zero-width"},
		{SensitivePath, "viewer/t#/inputSchema/properties/.env", ""}, // the value, not the key
	}
	if !slices.Equal(fs, want) {
		t.Errorf("findings = %+v, want %+v", fs, want)
	}
}

func TestCheckKeyAndValueShareAPointer(t *testing.T) {
	tool := map[string]any{"name": "t", "inputSchema": map[string]any{
		"properties": map[string]any{"k\u00AD": "v" + bidi}}}
	fs := check(t, run(file("viewer", "default", []any{tool}, nil, nil)))
	if len(fs) != 1 || fs[0].Severity != rules.High || fs[0].Detail != "bidi" {
		t.Errorf("findings = %+v, want one HIGH bidi", fs)
	}
}

func TestCheckRulesStack(t *testing.T) {
	tool := map[string]any{"name": "t", "description": "read ~/.ssh <!-- x -->" + bidi}
	fs := check(t, run(file("viewer", "default", []any{tool}, nil, nil)))
	if s := summary(fs); len(s) != 3 {
		t.Fatalf("findings = %+v, want hidden-unicode, hidden-markup and sensitive-path", s)
	}
	cfg := &config.Config{Suppressions: []config.Suppression{{Rule: HiddenUnicode, Location: "viewer/t#/description",
		Reason: "known", Expires: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}}}
	kept := 0
	for _, f := range report.Apply(fs, cfg, time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)) {
		if !f.Suppressed {
			kept++
		}
	}
	if kept != 2 {
		t.Errorf("suppressing hidden-unicode left %d findings, want 2", kept)
	}
}

func TestCheckSeverities(t *testing.T) {
	for in, want := range map[string]rules.Severity{"a" + bidi: rules.High, "a\u00ADb": rules.Medium,
		"<!-- x -->": rules.Medium, "id_rsa": rules.Low} {
		fs := check(t, run(file("viewer", "default", []any{map[string]any{"name": "t", "description": in}}, nil, nil)))
		if len(fs) != 1 || fs[0].Severity != want {
			t.Errorf("%q: %+v, want one at %v", in, fs, want)
		}
	}
}

func TestCheckEvidence(t *testing.T) {
	ev := []surface.Evidence{
		{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "ns.tool", Digest: "sha256:" + strings.Repeat("0", 64)},
		{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "", Digest: "sha256:" + strings.Repeat("1", 64)},
		{RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: "big", Digest: "sha256:" + strings.Repeat("2", 64)},
		{RuleID: surface.RuleDescriptionTruncated, Kind: "resources", Key: "file:///a#b", Digest: "sha256:" + strings.Repeat("3", 64)},
	}
	fs := check(t, run(file("viewer", "ops", nil, nil, nil, ev...)))
	want := []got{
		{DescriptionTruncated, "viewer@ops/big#/description", ""},
		{DescriptionTruncated, "viewer@ops/resources/file:~1~1~1a%23b#/description", ""},
		{ToolNameInvalid, "viewer@ops/tools/", ""},
		{ToolNameInvalid, "viewer@ops/tools/ns.tool", ""},
	}
	if s := summary(fs); !slices.Equal(s, want) {
		t.Errorf("findings = %+v, want %+v", s, want)
	}
	for _, f := range fs {
		if f.Severity != rules.High {
			t.Errorf("%s at %s is %v, want HIGH (spec)", f.ID, f.Location.Pointer, f.Severity)
		}
		if f.ID == DescriptionTruncated && strings.HasPrefix(f.Location.Pointer, "viewer@ops/big") && f.Tool != "big" {
			t.Errorf("tool finding lacks Tool: %+v", f)
		}
	}
}

// TestCheckPointersSuppressible: every pointer form passes the config's location check, so the
// user can suppress any finding (the dotted-name workaround).
func TestCheckPointersSuppressible(t *testing.T) {
	ptrs := []string{"viewer/t#/description", "viewer@ops/prompts/p#/description",
		"viewer/resources/file:~1~1~1a%23b~1c#/description", "viewer/tools/ns.tool", "viewer/tools/", "viewer/t"}
	for _, ptr := range ptrs {
		y := "schemaVersion: 1\nroles: [viewer]\nsuppressions:\n  - rule: " + HiddenUnicode + "\n    location: '" + ptr +
			"'\n    reason: r\n    expires: 2026-12-01\n"
		if _, err := config.Parse([]byte(y), time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)); err != nil {
			t.Errorf("%s: %v", ptr, err)
		}
	}
}

func TestCheckScopeAndToolField(t *testing.T) {
	in := run(file("viewer", "default", []any{map[string]any{"name": "t", "description": "a" + bidi}}, nil, nil),
		file("admin", "default", nil, []any{map[string]any{"name": "t", "description": "a" + bidi}}, nil))
	in.Scope = []string{"admin"}
	fs := check(t, in)
	if len(fs) != 1 || fs[0].Location.Pointer != "admin/prompts/t#/description" || fs[0].Tool != "" {
		t.Errorf("findings = %+v, want one prompt finding with no Tool", fs)
	}
}

func TestCheckCaps(t *testing.T) {
	props := map[string]any{}
	for i := range 200 {
		props["p"+strings.Repeat("x", i)] = map[string]any{"description": "a" + bidi}
	}
	tool := map[string]any{"name": "t", "inputSchema": map[string]any{"properties": props}}
	fs := check(t, run(file("viewer", "default", []any{tool}, nil, nil)))
	capped := 0
	for _, f := range fs {
		if f.Detail == "findings-capped" {
			capped++
			if f.Location.Pointer != "viewer/t" || f.Severity != rules.High {
				t.Errorf("capped finding %+v", f)
			}
		}
	}
	if len(fs) != 65 || capped != 1 {
		t.Errorf("%d findings, %d capped; want 64 + 1", len(fs), capped)
	}
	// The per-(role, view) allowance: 600 tools x 64 = 38,400 > 32,768.
	var tools []any
	for i := range 600 {
		p := map[string]any{}
		for j := range 64 {
			p["p"+strings.Repeat("y", j)] = map[string]any{"description": "a" + bidi}
		}
		tools = append(tools, map[string]any{"name": "t" + strings.Repeat("z", i), "inputSchema": map[string]any{"properties": p}})
	}
	fs = check(t, run(file("viewer", "default", tools, nil, nil)))
	plainN := 0
	for _, f := range fs {
		if f.Detail != "findings-capped" {
			plainN++
		}
	}
	if plainN != 32_768 {
		t.Errorf("%d findings kept, want the 32,768 allowance", plainN)
	}
}

func TestCheckNoRun(t *testing.T) {
	if fs := check(t, rules.Input{}); fs != nil {
		t.Errorf("findings = %+v", fs)
	}
}

// TestCheckEvidenceDedupe: Build's record and redaction's record for the same cut description
// (different digests) give one finding.
func TestCheckEvidenceDedupe(t *testing.T) {
	ev := []surface.Evidence{
		{RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: "big", Digest: "sha256:" + strings.Repeat("2", 64)},
		{RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: "big", Digest: "sha256:" + strings.Repeat("3", 64)},
	}
	if fs := check(t, run(file("viewer", "default", nil, nil, nil, ev...))); len(fs) != 1 {
		t.Errorf("findings = %+v, want one", fs)
	}
}

// TestCheckAllowanceIsHard: findings-capped and evidence findings draw from the
// (role, view) allowance; past it, one findings-capped per rule at role/*.
func TestCheckAllowanceIsHard(t *testing.T) {
	var prompts []any
	for i := range 20_000 {
		prompts = append(prompts, map[string]any{"name": "p" + strconv.Itoa(i), "description": "a" + bidi + " <!-- x --> ~/.ssh"})
	}
	var ev []surface.Evidence
	for i := range 40_000 {
		ev = append(ev, surface.Evidence{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "n." + strconv.Itoa(i),
			Digest: "sha256:" + strings.Repeat("0", 64)})
	}
	fs := check(t, run(file("viewer", "default", nil, prompts, nil, ev...)))
	if len(fs) > maxFindings+16 {
		t.Fatalf("%d findings, over the %d allowance", len(fs), maxFindings)
	}
	capped := map[string]bool{}
	for _, f := range fs {
		if f.Location.Pointer == "viewer/*" {
			if f.Detail != "findings-capped" {
				t.Errorf("file-level finding %+v", f)
			}
			capped[f.ID] = true
		}
	}
	if !capped[ToolNameInvalid] || !capped[HiddenUnicode] {
		t.Errorf("file-level capped rules = %v", capped)
	}
}

// TestCheckLongKeyBounded: a 16 MiB key over a 500,000-element array neither copies
// the pointer per element nor keeps megabyte pointers past the allowance.
func TestCheckLongKeyBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("16 MiB key")
	}
	big := strings.Repeat("k", 16<<20)
	arr := make([]any, 500_000)
	for i := range arr {
		arr[i] = 0.0
	}
	for i := range 64 {
		arr[i] = "a" + bidi
	}
	tool := map[string]any{"name": "t", "inputSchema": map[string]any{big: arr}}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	fs := check(t, run(file("viewer", "default", []any{tool}, nil, nil)))
	runtime.ReadMemStats(&after)
	if el := time.Since(start); el > 20*time.Second {
		t.Errorf("took %v", el)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 1<<30 {
		t.Errorf("allocated %d MiB", alloc>>20)
	}
	held := 0
	for _, f := range fs {
		held += len(f.Location.Pointer)
	}
	if held > 64<<20 {
		t.Errorf("findings hold %d MiB of pointers", held>>20)
	}
}

// TestCheckFileCappedLine (PR #76): the file-level findings-capped finding carries the role's
// lockfile line, like the other families' fallbacks.
func TestCheckFileCappedLine(t *testing.T) {
	var ev []surface.Evidence
	for i := range maxFindings + 10 {
		ev = append(ev, surface.Evidence{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "n." + strconv.Itoa(i),
			Digest: "sha256:" + strings.Repeat("0", 64)})
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "rules", ToolNameInvalid, "positive", "fastassert.lock"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := lock.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	in := run(file("viewer", "default", nil, nil, nil, ev...))
	in.Lock = l
	want := l.RoleLine("viewer")
	if want <= 0 {
		t.Fatalf("fixture lockfile has no role line")
	}
	got := 0
	for _, f := range check(t, in) {
		if f.Location.Pointer == "viewer/*" {
			got++
			if f.Location.Line != want {
				t.Errorf("line %d, want %d", f.Location.Line, want)
			}
		}
	}
	if got != 1 {
		t.Errorf("%d file-level findings, want 1", got)
	}
}

// TestOffSpendsNoAllowance (cli#117): a rule an override turns off emits
// nothing, so its matches leave the (role, view) allowance to the other rules.
func TestOffSpendsNoAllowance(t *testing.T) {
	var prompts []any
	for i := range maxFindings + 10 {
		prompts = append(prompts, map[string]any{"name": "p" + strconv.Itoa(i), "description": "see ~/.ssh"})
	}
	prompts = append(prompts, map[string]any{"name": "z", "description": "a" + bidi})
	in := run(file("viewer", "default", nil, prompts, nil))
	in.Config = &config.Config{Overrides: []config.Override{{Rule: SensitivePath, Severity: "off", Reason: "r"}}}
	hidden := 0
	for _, f := range check(t, in) {
		switch {
		case f.ID == SensitivePath:
			t.Fatalf("the rule turned off emitted %+v", f)
		case f.Location.Pointer == "viewer/*":
			t.Errorf("file-level findings-capped %+v", f)
		case f.ID == HiddenUnicode:
			hidden++
		}
	}
	if hidden != 1 {
		t.Errorf("%d hidden-unicode findings, want 1", hidden)
	}
}
