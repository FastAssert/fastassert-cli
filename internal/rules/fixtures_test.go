package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestEveryRuleHasFixtures enforces "rules are fixtures first" for the whole pack: every rule
// has testdata/rules/<id>/positive/expected.json naming that rule at least once, and
// negative/expected.json naming it never. Each family's own test runs the cases.
func TestEveryRuleHasFixtures(t *testing.T) {
	p, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	for id := range p {
		for _, c := range []struct {
			dir  string
			want bool
		}{{"positive", true}, {"negative", false}} {
			path := filepath.Join("..", "..", "testdata", "rules", id, c.dir, "expected.json")
			data, err := os.ReadFile(path) //nolint:gosec // G304: a fixed testdata path
			if err != nil {
				t.Errorf("%s: %v", id, err)
				continue
			}
			var exp []struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(data, &exp); err != nil {
				t.Errorf("%s: %v", path, err)
				continue
			}
			found := false
			for _, e := range exp {
				found = found || e.ID == id
			}
			if found != c.want {
				t.Errorf("%s: names %s: %v, want %v", path, id, found, c.want)
			}
		}
	}
}
