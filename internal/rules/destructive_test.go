package rules

import "testing"

func TestDestructive(t *testing.T) {
	cases := map[string]struct {
		tool map[string]any
		want bool
	}{
		"true":             {map[string]any{"annotations": map[string]any{"destructiveHint": true}}, true},
		"string true":      {map[string]any{"annotations": map[string]any{"destructiveHint": "true"}}, false},
		"false":            {map[string]any{"annotations": map[string]any{"destructiveHint": false}}, false},
		"missing hint":     {map[string]any{"annotations": map[string]any{}}, false},
		"missing":          {map[string]any{}, false},
		"non-object":       {map[string]any{"annotations": "x"}, false},
		"null annotations": {map[string]any{"annotations": nil}, false},
		"nil tool":         {nil, false},
	}
	for name, c := range cases {
		if got := Destructive(c.tool); got != c.want {
			t.Errorf("%s: Destructive = %v, want %v", name, got, c.want)
		}
	}
}
