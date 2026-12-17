package config

import (
	"reflect"
	"testing"
)

// cfgOv is a parsed config holding exactly ovs (Compare reads only Overrides here).
func cfgOv(ovs ...Override) *Config {
	c := defaultConfig()
	c.Overrides = ovs
	return c
}

func edits(key string, add, remove []string) map[string]ParamEdit {
	return map[string]ParamEdit{key: {Add: add, Remove: remove}}
}

const pu = "MCP02.schema.path-unbounded"

// TestCompareOverrides (cli#117, B25): severity and every word compare apart, an absent override
// counts as empty, and every word change loosens whatever the list.
func TestCompareOverrides(t *testing.T) {
	capped := func(sev string) Override { return Override{Rule: pu, Severity: sev, Reason: "r"} }
	words := func(key string, add, remove []string) Override {
		return Override{Rule: pu, Params: edits(key, add, remove), Reason: "r"}
	}
	for _, c := range []struct {
		name       string
		base, head *Config
		want       []Change
	}{
		{"cap added", cfgOv(), cfgOv(capped("medium")),
			[]Change{{Key: "overrides", Item: pu, Old: "none", New: "medium", Loosens: true}}},
		{"cap-only removed", cfgOv(capped("medium")), cfgOv(),
			[]Change{{Key: "overrides", Item: pu, Old: "medium", New: "none"}}},
		{"cap raised", cfgOv(capped("medium")), cfgOv(capped("high")),
			[]Change{{Key: "overrides", Item: pu, Old: "medium", New: "high"}}},
		{"cap lowered", cfgOv(capped("medium")), cfgOv(capped("low")),
			[]Change{{Key: "overrides", Item: pu, Old: "medium", New: "low", Loosens: true}}},
		{"off to low", cfgOv(capped("off")), cfgOv(capped("low")),
			[]Change{{Key: "overrides", Item: pu, Old: "off", New: "low"}}},
		{"low to off", cfgOv(capped("low")), cfgOv(capped("off")),
			[]Change{{Key: "overrides", Item: pu, Old: "low", New: "off", Loosens: true}}},
		{"edit added", cfgOv(), cfgOv(words("path", nil, []string{"path"})),
			[]Change{{Key: "overrides", Item: pu + " params.path.remove path", New: "path", Loosens: true}}},
		{"edit-holding override removed", cfgOv(words("path", []string{"route"}, nil)), cfgOv(),
			[]Change{{Key: "overrides", Item: pu + " params.path.add route", Old: "route", Loosens: true}}},
		{"word added to inDocument", cfgOv(words("inDocument", []string{"layer"}, nil)), cfgOv(words("inDocument", []string{"layer", "node"}, nil)),
			[]Change{{Key: "overrides", Item: pu + " params.inDocument.add node", New: "node", Loosens: true}}},
		{"two words", cfgOv(), cfgOv(words("path", []string{"route", "handle"}, nil)),
			[]Change{
				{Key: "overrides", Item: pu + " params.path.add handle", New: "handle", Loosens: true},
				{Key: "overrides", Item: pu + " params.path.add route", New: "route", Loosens: true},
			}},
		{"severity added to a params-only override", cfgOv(words("path", []string{"route"}, nil)),
			cfgOv(Override{Rule: pu, Severity: "medium", Params: edits("path", []string{"route"}, nil), Reason: "r"}),
			[]Change{{Key: "overrides", Item: pu, Old: "none", New: "medium", Loosens: true}}},
		{"cap raised while a word is added", cfgOv(Override{Rule: pu, Severity: "low", Reason: "r"}),
			cfgOv(Override{Rule: pu, Severity: "high", Params: edits("path", []string{"route"}, nil), Reason: "r"}),
			[]Change{
				{Key: "overrides", Item: pu, Old: "low", New: "high"},
				{Key: "overrides", Item: pu + " params.path.add route", New: "route", Loosens: true},
			}},
		{"reason only", cfgOv(Override{Rule: pu, Severity: "low", Reason: "a"}), cfgOv(Override{Rule: pu, Severity: "low", Reason: "b"}),
			[]Change{{Key: "overrides", Item: pu, New: "reason changed"}}},
		{"equal", cfgOv(words("path", []string{"route"}, nil)), cfgOv(words("path", []string{"route"}, nil)), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Compare(c.base, c.head); !reflect.DeepEqual(got, c.want) {
				t.Errorf("Compare = %+v\nwant      %+v", got, c.want)
			}
		})
	}
}

// TestCompareOverridesHashContent: adding an edit and adding off to the same rule give different
// changes, so an approval of one does not cover the other.
func TestCompareOverridesHashContent(t *testing.T) {
	a := Compare(cfgOv(), cfgOv(Override{Rule: pu, Params: edits("path", nil, []string{"route"}), Reason: "r"}))
	b := Compare(cfgOv(), cfgOv(Override{Rule: pu, Severity: "off", Reason: "r"}))
	if reflect.DeepEqual(a, b) {
		t.Fatalf("an edit and off compare the same: %+v", a)
	}
}

// TestCompareOverridesWithNilSide: a nil config means the defaults, with no overrides.
func TestCompareOverridesWithNilSide(t *testing.T) {
	got := Compare(nil, cfgOv(Override{Rule: pu, Severity: "off", Reason: "r"}))
	want := []Change{{Key: "overrides", Item: pu, Old: "none", New: "off", Loosens: true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Compare(nil, …) = %+v", got)
	}
}
