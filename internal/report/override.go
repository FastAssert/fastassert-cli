package report

import (
	"slices"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// Override applies the overrides' severities (cli#117, B25) to a copy of fs: off drops a rule's
// findings, a cap lowers each finding above it and never raises one, and every finding of an
// overridden rule is marked Overridden. Applying it twice changes nothing.
func Override(fs []Finding, ovs []config.Override) []Finding {
	if len(ovs) == 0 {
		return slices.Clone(fs)
	}
	sev := make(map[string]string, len(ovs))
	for _, o := range ovs {
		sev[o.Rule] = o.Severity
	}
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		s, ok := sev[f.ID]
		switch {
		case !ok:
		case s == "off":
			continue
		default:
			f.Overridden = true
			if c, err := rules.ParseSeverity(s); err == nil && f.Severity > c {
				f.Severity = c
			}
		}
		out = append(out, f)
	}
	return out
}
