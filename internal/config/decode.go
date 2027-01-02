// Package config loads fastassert.yaml strictly and safely. This file is the decode layer: it
// bounds the input, refuses the YAML features that make a config ambiguous or expensive
// (aliases, anchors, merge keys, explicit tags, several documents), then decodes into a private
// struct with unknown and duplicate keys as errors.
package config

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/FastAssert/fastassert-cli/internal/secrets"
)

// Limits of the decode layer.
const (
	// FileName is the config file at the repository (or server path) root.
	FileName = "fastassert.yaml"
	// MaxBytes is the largest config accepted: 256 KiB.
	MaxBytes = 262144

	// maxEntries bounds every mapping and sequence, which keeps the library's O(n^2)
	// duplicate-key scan in the second pass small.
	maxEntries = 1000
	// maxMessage is the longest library message kept, before the ellipsis.
	maxMessage = 256
)

// ErrTooLarge is returned when the input is over MaxBytes. Callers map it to exit 4.
var ErrTooLarge = errors.New("fastassert.yaml exceeds 262144 bytes")

// Error is a configuration error. It names the line when one is known, else the key path.
type Error struct {
	Line      int
	Path, Msg string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return FileName + ":" + strconv.Itoa(e.Line) + ": " + e.Msg
	}
	return e.Path + ": " + e.Msg
}

// config is the decode target. Its yaml tags are the one source of truth for the keys; its name
// is what the library prints in "field X not found in type config.config".
type config struct {
	SchemaVersion string              `yaml:"schemaVersion"`
	Server        string              `yaml:"server"`
	Start         string              `yaml:"start"`
	Env           []string            `yaml:"env"`
	Roles         []string            `yaml:"roles"`
	Views         map[string][]string `yaml:"views"`
	Discovery     string              `yaml:"discovery"`
	IgnoreTools   []string            `yaml:"ignoreTools"`
	VolatileTools []string            `yaml:"volatileTools"`
	Approvers     []string            `yaml:"approvers"`
	CI            ciConfig            `yaml:"ci"`
	Suppressions  []suppression       `yaml:"suppressions"`
	Overrides     []override          `yaml:"overrides"`
}

type ciConfig struct {
	FailOn          string                       `yaml:"failOn"`
	Paths           []string                     `yaml:"paths"`
	RequireVerified bool                         `yaml:"requireVerified"`
	Build           string                       `yaml:"build"`
	SARIF           string                       `yaml:"sarif"`
	RoleEnv         map[string]map[string]string `yaml:"roleEnv"`
}

type suppression struct {
	Rule     string `yaml:"rule"`
	Location string `yaml:"location"`
	Reason   string `yaml:"reason"`
	// Expires stays text so a timestamp keeps its source spelling; validation parses it.
	Expires string `yaml:"expires"`
}

// decode is the safety layer. Step 0 checks the raw bytes; pass 1 decodes to a yaml.Node (which
// never expands aliases) and walks it; pass 2 decodes into config with KnownFields.
func decode(data []byte) (*config, error) {
	if len(data) > MaxBytes {
		return nil, ErrTooLarge
	}
	// The library would transcode UTF-16; a config is UTF-8 only.
	if bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF}) {
		return nil, &Error{Line: 1, Msg: "UTF-16 is not supported; save the file as UTF-8"}
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	switch err := dec.Decode(&doc); {
	case errors.Is(err, io.EOF):
		return &config{}, nil // no content: an empty mapping; validation asks for schemaVersion
	case err != nil:
		return nil, libraryError(err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, libraryError(err)
		}
		return nil, &Error{Line: extra.Line, Msg: "more than one document; keep one document per file"}
	}

	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if err := walk(root); err != nil {
		return nil, err
	}
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return &config{}, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, &Error{Line: root.Line, Msg: "top level must be a mapping of keys"}
	}

	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	var c config
	if err := strict.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, libraryError(err)
	}
	return &c, nil
}

// walk applies our own refusals to every node. It inspects only what it finds and never assumes
// a kind; mismatches between kind and field are pass 2's.
func walk(n *yaml.Node) error {
	at := func(msg string) error { return &Error{Line: n.Line, Msg: msg} }
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return at("anchors and aliases are not allowed; write the value out")
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return at("explicit tags are not allowed; write a plain value")
	}
	switch n.Kind {
	case yaml.MappingNode:
		if len(n.Content)/2 > maxEntries {
			return at("mapping has more than 1000 entries")
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Kind == yaml.ScalarNode && k.Tag == "!!merge" {
				return &Error{Line: k.Line, Msg: "merge keys are not allowed; write the keys out"}
			}
		}
	case yaml.SequenceNode:
		if len(n.Content) > maxEntries {
			return at("sequence has more than 1000 entries")
		}
	}
	for _, c := range n.Content {
		if err := walk(c); err != nil {
			return err
		}
	}
	return nil
}

var lineRE = regexp.MustCompile(`^line (\d+): (.*)$`)

// libraryError re-prefixes the library's messages as *Error, one per line of a TypeError.
func libraryError(err error) error {
	var msgs []string
	var te *yaml.TypeError
	if errors.As(err, &te) {
		msgs = te.Errors
	} else {
		msgs = []string{strings.TrimPrefix(err.Error(), "yaml: ")}
	}
	var out []error
	for _, m := range msgs {
		e := &Error{Path: FileName, Msg: m}
		if sm := lineRE.FindStringSubmatch(m); sm != nil {
			e.Line, _ = strconv.Atoi(sm[1])
			e.Msg = sm[2]
		}
		e.Msg = clip(e.Msg)
		out = append(out, e)
	}
	return errors.Join(out...)
}

// clip makes a library message safe to print: control and format characters become '?', and it
// is cut to maxMessage bytes (on a rune boundary) plus an ellipsis.
func clip(s string) string {
	s = secrets.Redact(s) // first: the map would break up a colour code before a token, and the cut a long token
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
	if len(s) <= maxMessage {
		return s
	}
	cut := maxMessage
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
