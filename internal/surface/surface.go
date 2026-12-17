// Package surface is the model and file format of one recorded MCP tool surface: what a
// server listed for one role and view during one test run. Build assembles it from the pages a
// helper sends; Encode and Decode are the only way it is written and read, so a file on disk is
// either exactly what this package would write or it is refused. Spec: "fastassert surface".
package surface

import (
	"errors"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/canon"
)

// Limits (S5 to S7). The spec's "64 KB" and "32 MB" are taken as KiB and MiB.
const (
	SchemaVersion  = 1
	DefaultView    = "default"
	MaxTools       = 5000
	MaxRunBytes    = 32 << 20
	MaxDescription = 64 << 10
	MaxPages       = 500
	MaxEvidenceKey = 256

	// MaxValues caps the JSON values (objects, arrays and scalars; keys are not counted) in one
	// stdin envelope, one page and one surface file. It is a v0.1 cap, about 120x a 5,000-tool
	// surface with small schemas, and a refusal names it. Parsing allocates at most about
	// MaxValues x 250 B (about 250 MiB) plus about 3 x the input bytes.
	MaxValues = 1 << 20

	// MaxRunValues caps the values of the entries of all a run's surface files together, as
	// dump writes them and ReadDir reads them, at the lockfile cap (lock.MaxValues): several roles
	// each under MaxValues cannot hold more together. The lockfile adds its envelope, evidence
	// and kept roles, so lock --update can still refuse a run at this cap (exit 4) (cli#46).
	MaxRunValues = 1 << 20

	maxToolName     = 128
	maxProducerName = 128
	maxProducerVer  = 64
	maxServerField  = 128
)

// Method says how a surface was obtained (closed set).
type Method string

// The methods a surface file may carry.
const (
	MethodTest Method = "test"
	MethodDump Method = "dump"
	MethodSpec Method = "spec"
	MethodLive Method = "live"
)

// Rule IDs of the evidence a surface file may carry (S9). Their severity and message come from
// the rule pack at audit time.
const (
	RuleToolNameInvalid      = "MCP03.poison.tool-name-invalid"
	RuleDescriptionTruncated = "MCP03.poison.description-truncated"
	RulePaginationUnbounded  = "SURFACE.pagination-unbounded"
)

// Errors returned by Encode and Decode; test with errors.Is.
var (
	ErrVersion      = errors.New("unsupported surface file version")
	ErrInvalid      = errors.New("invalid surface")
	ErrNotCanonical = errors.New("not written by this fastassert")
	ErrTooLarge     = errors.New("surface too large")
)

// Producer names the helper that sent the pages.
type Producer struct{ Name, Version string }

// Server is the server block from the helper's initialize result (S12).
type Server struct{ Name, Version, ProtocolVersion string }

// Evidence records that something was skipped, cut or left incomplete (S9). JSON keys are
// ruleId, kind, key and digest. Digest is "sha256:" and 64 lower-case hex digits: of the raw
// entry (canon.Hash) for a skipped tool, of the whole original description for a cut one, and
// empty for an incomplete listing. Without it, a skipped or cut entry could change while the
// file stayed the same, because the key is cut and the content is not kept.
type Evidence struct{ RuleID, Kind, Key, Digest string }

// File is one surface file: the entries one role saw in one view.
type File struct {
	Method                    Method
	Role, View, RunID         string
	Producer                  Producer
	Server                    *Server
	Tools, Prompts, Resources []any
	Evidence                  []Evidence
}

// SurfaceOrder is the key order of a surface file (S1): the lockfile entry order plus evidence.
var SurfaceOrder = canon.Order{
	Top: []string{"schemaVersion", "method", "role", "view", "runId", "producer", "server",
		"tools", "prompts", "resources", "evidence"},
	Entries: map[string][]string{
		"tools":     canon.LockOrder.Entries["tools"],
		"prompts":   canon.LockOrder.Entries["prompts"],
		"resources": canon.LockOrder.Entries["resources"],
		"evidence":  {"ruleId", "kind", "key", "digest"},
	},
}

// ValidID reports whether s is usable as a role, view or run ID (S2): 1 to 64 characters from
// [A-Za-z0-9_-], and not a Windows device name, because these strings become file names.
func ValidID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return !isDeviceName(s)
}

func isDeviceName(s string) bool {
	l := strings.ToLower(s)
	switch l {
	case "con", "prn", "aux", "nul":
		return true
	}
	if len(l) == 4 && (strings.HasPrefix(l, "com") || strings.HasPrefix(l, "lpt")) {
		return l[3] >= '1' && l[3] <= '9'
	}
	return false
}

// FileName is the name of the file holding one role and view: <role>.json for the default
// view, <role>@<view>.json otherwise. Both must satisfy ValidID.
func FileName(role, view string) string {
	if view == DefaultView {
		return role + ".json"
	}
	return role + "@" + view + ".json"
}
