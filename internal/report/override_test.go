package report

import (
	"reflect"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

const (
	ovPath = "MCP02.schema.path-unbounded"
	ovURL  = "MCP02.schema.url-unbounded"
)

func ovFindings() []Finding {
	return []Finding{
		{ID: ovPath, Severity: rules.High, Location: Location{Pointer: "v/a#/p"}},
		{ID: ovPath, Severity: rules.Low, Location: Location{Pointer: "v/a#/q"}},
		{ID: ovURL, Severity: rules.Medium, Location: Location{Pointer: "v/a#/u"}},
		{ID: ovPath, Severity: rules.High, Detail: "findings-capped", Location: Location{Pointer: "v/a#"}},
	}
}

// TestOverrideCapsAndDrops (cli#117, B25): a cap lowers and never raises, off drops, every
// finding of an overridden rule is marked, and other rules are untouched.
func TestOverrideCapsAndDrops(t *testing.T) {
	capped := Override(ovFindings(), []config.Override{{Rule: ovPath, Severity: "medium", Reason: "r"}})
	want := ovFindings()
	want[0].Severity, want[0].Overridden = rules.Medium, true
	want[1].Overridden = true                                 // LOW stays LOW
	want[3].Severity, want[3].Overridden = rules.Medium, true // the summary is capped too
	if !reflect.DeepEqual(capped, want) {
		t.Errorf("capped =\n%+v\nwant\n%+v", capped, want)
	}
	off := Override(ovFindings(), []config.Override{{Rule: ovPath, Severity: "off", Reason: "r"}})
	if len(off) != 1 || off[0].ID != ovURL || off[0].Overridden {
		t.Errorf("off = %+v, want only the untouched url finding", off)
	}
	params := Override(ovFindings(), []config.Override{{Rule: ovPath, Params: map[string]config.ParamEdit{"path": {Remove: []string{"path"}}}, Reason: "r"}})
	for i, f := range params {
		if f.Severity != ovFindings()[i].Severity || f.Overridden != (f.ID == ovPath) {
			t.Errorf("params-only override: %+v", f)
		}
	}
	if again := Override(capped, []config.Override{{Rule: ovPath, Severity: "medium", Reason: "r"}}); !reflect.DeepEqual(again, capped) {
		t.Errorf("Override is not idempotent: %+v", again)
	}
	if got := Override(ovFindings(), nil); !reflect.DeepEqual(got, ovFindings()) {
		t.Errorf("no overrides changed findings: %+v", got)
	}
}

// TestOverrideDoesNotAlias: the input slice is left as it was.
func TestOverrideDoesNotAlias(t *testing.T) {
	in := ovFindings()
	_ = Override(in, []config.Override{{Rule: ovPath, Severity: "low", Reason: "r"}})
	if !reflect.DeepEqual(in, ovFindings()) {
		t.Errorf("input changed: %+v", in)
	}
}

// TestApplyOverrides: Apply applies the config's overrides before ignoreTools and suppressions.
func TestApplyOverrides(t *testing.T) {
	cfg := &config.Config{Overrides: []config.Override{{Rule: ovPath, Severity: "off", Reason: "r"}}}
	got := Apply(ovFindings(), cfg, time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	if len(got) != 1 || got[0].ID != ovURL {
		t.Errorf("Apply = %+v", got)
	}
}
