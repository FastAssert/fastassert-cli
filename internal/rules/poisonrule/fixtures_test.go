package poisonrule

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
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

// loadCase reads a fixture directory the way audit does.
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
	return rules.Input{Run: set, Lock: l, Changes: lock.Diff(l, set, lock.DiffOptions{}), Config: cfg}
}

func TestFixtures(t *testing.T) {
	p, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "..", "testdata", "rules")
	for id := range p {
		if !strings.HasPrefix(id, "MCP03.poison.") && !strings.HasPrefix(id, "MCP01.secrets.") {
			continue
		}
		for _, kind := range []string{"positive", "negative"} {
			dir := filepath.Join(root, id, kind)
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
				key := func(e expected) string { return e.Pointer + "\x00" + e.ID + "\x00" + e.Detail }
				slices.SortFunc(got, func(a, b expected) int { return strings.Compare(key(a), key(b)) })
				slices.SortFunc(want, func(a, b expected) int { return strings.Compare(key(a), key(b)) })
				if !slices.Equal(got, want) {
					t.Fatalf("got %+v\nwant %+v", got, want)
				}
			})
		}
	}
}
