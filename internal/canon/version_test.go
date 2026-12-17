package canon

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// TestNewerVersionWording (cli#86): a lockfile from a newer fastassert says to upgrade, and is
// still an ErrSchemaVersion for callers that only know that; a version-1 file with an unknown key
// is a plain invalid, never reported as version skew.
func TestNewerVersionWording(t *testing.T) {
	_, err := CanonicalLock([]byte(`{"schemaVersion":2,"method":"test","roles":["a"],"instructions":[]}`))
	if !errors.Is(err, ErrNewerVersion) || !errors.Is(err, ErrSchemaVersion) || !strings.Contains(err.Error(), "upgrade fastassert") {
		t.Errorf("v2: %v", err)
	}
	_, err = CanonicalLock([]byte(`{"schemaVersion":1,"method":"test","roles":["a"],"instructions":[]}`))
	if !errors.Is(err, ErrUnknownKey) || errors.Is(err, ErrNewerVersion) || strings.Contains(err.Error(), "upgrade") {
		t.Errorf("v1 with an unknown key: %v", err)
	}
}

// TestNotNewerVersions (cli#86): only a higher integer is "newer"; every other bad version
// stays a plain ErrSchemaVersion, so lock --update can still rewrite a corrupt file (R16).
func TestNotNewerVersions(t *testing.T) {
	for _, v := range []any{1.5, 0.0, -1.0, "2", true, math.Inf(1), math.NaN()} {
		doc := map[string]any{"schemaVersion": v, "method": "test", "roles": []any{"a"}}
		err := Canonicalize(doc)
		if !errors.Is(err, ErrSchemaVersion) || errors.Is(err, ErrNewerVersion) {
			t.Errorf("schemaVersion %v: %v, want a plain ErrSchemaVersion", v, err)
		}
	}
}
