package rolesrule

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

type expected struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Pointer  string `json:"pointer"`
	Detail   string `json:"detail,omitempty"`
}

// kinds are the fixture cases of a rule: positive and negative (both required), and
// positive-ci (optional: a positive case with base/fastassert.lock, for a CI run with --base).
var kinds = []string{"positive", "negative", "positive-ci"}

// loadCase reads a fixture directory the way audit does; a base/fastassert.lock, when present,
// is the base lockfile of a CI run with --base.
func loadCase(t *testing.T, dir string) rules.Input {
	t.Helper()
	cfg, err := config.Load(dir, time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var l *lock.Lock
	raw, err := lock.ReadFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if raw != nil {
		if l, err = lock.Read(raw); err != nil {
			t.Fatal(err)
		}
	}
	files, err := surface.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	set, err := surface.Merge(files)
	if err != nil {
		t.Fatal(err)
	}
	in := rules.Input{Run: set, Lock: l, Changes: lock.Diff(l, set, lock.DiffOptions{}), Config: cfg}
	if _, err := os.Stat(filepath.Join(dir, "base")); err == nil {
		raw, err := lock.ReadFile(filepath.Join(dir, "base"))
		if err != nil || raw == nil {
			t.Fatalf("base lockfile: %v", err)
		}
		base, err := lock.Read(raw)
		if err != nil {
			t.Fatal(err)
		}
		in.Base = base.Names()
		in.CI = true
	}
	return in
}

// fixtureFindings runs Check on every roles fixture case, keyed by "<id>/<kind>".
func fixtureFindings(t *testing.T, p rules.Pack) map[string][]report.Finding {
	t.Helper()
	root := filepath.Join("..", "..", "..", "testdata", "rules")
	out := map[string][]report.Finding{}
	for id := range p {
		if !strings.HasPrefix(id, "MCP02.roles.") {
			continue
		}
		for _, kind := range kinds {
			dir := filepath.Join(root, id, kind)
			if _, err := os.Stat(dir); err != nil {
				continue // TestFixtures reports it
			}
			fs, err := Check(loadCase(t, dir), p)
			if err != nil {
				t.Fatal(err)
			}
			out[id+"/"+kind] = fs
		}
	}
	return out
}

// TestSeverityCap: across every fixture, no finding is above its rule's YAML severity, and the
// only lowered ones are destructive-visible-low and gained-visibility to medium.
func TestSeverityCap(t *testing.T) {
	p, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, fs := range fixtureFindings(t, p) {
		for _, f := range fs {
			n++
			max := p[f.ID].Severity
			lowered := (f.ID == DestructiveVisibleLow || f.ID == GainedVisibility) && f.Severity == rules.Medium
			if f.Severity > max || (f.Severity < max && !lowered) {
				t.Errorf("%s: %s at %s is %s (rule maximum %s)", name, f.ID, f.Location.Pointer, f.Severity, max)
			}
		}
	}
	if n == 0 {
		t.Fatal("no fixture findings")
	}
}

func TestFixtures(t *testing.T) {
	p, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "..", "testdata", "rules")
	for id := range p {
		if !strings.HasPrefix(id, "MCP02.roles.") {
			continue
		}
		for _, kind := range kinds {
			dir := filepath.Join(root, id, kind)
			if _, err := os.Stat(dir); err != nil && kind == "positive-ci" {
				continue
			}
			t.Run(id+"/"+kind, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join(dir, "expected.json")) //nolint:gosec // G304: a fixed testdata path
				if err != nil {
					t.Fatal(err)
				}
				var want []expected
				if err := json.Unmarshal(data, &want); err != nil {
					t.Fatal(err)
				}
				fs, err := Check(loadCase(t, dir), p)
				if err != nil {
					t.Fatal(err)
				}
				got := []expected{}
				for _, f := range fs {
					got = append(got, expected{f.ID, f.Severity.String(), f.Location.File, f.Location.Line, f.Location.Pointer, f.Detail})
				}
				byPointerID := func(a, b expected) int {
					return cmp.Or(strings.Compare(a.Pointer, b.Pointer), strings.Compare(a.ID, b.ID))
				}
				slices.SortFunc(got, byPointerID)
				slices.SortFunc(want, byPointerID)
				if !slices.Equal(got, want) {
					t.Fatalf("got %+v\nwant %+v", got, want)
				}
			})
		}
	}
}
