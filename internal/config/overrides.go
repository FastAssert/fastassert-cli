package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Override tunes one built-in rule for this repository (cli#117, TECH-SPEC B25). Parse checks
// only its shape; rules.CheckOverrides checks the rule and words against the binary's pack.
type Override struct {
	Rule     string               // a rule ID; rules.CheckOverrides refuses one a suppression cannot name
	Severity string               // "", info, low, medium, high or off
	Params   map[string]ParamEdit // list key -> edit; nil when absent
	Reason   string               // non-blank
}

// ParamEdit adds words to and removes words from one of a rule's lists, as written.
type ParamEdit struct{ Add, Remove []string }

// override and paramEdit are the decode targets.
type override struct {
	Rule     string               `yaml:"rule"`
	Severity string               `yaml:"severity"`
	Params   map[string]paramEdit `yaml:"params"`
	Reason   string               `yaml:"reason"`
}

type paramEdit struct{ Add, Remove []string }

// msgParamShape is the error for a params value that is not an add/remove mapping, such as the
// flat params: { remove: [path] }.
const msgParamShape = "each params entry is a list key with add and remove lists, e.g. params: { path: { remove: [path] } }"

// UnmarshalYAML decodes one params value. A custom unmarshaller does not inherit KnownFields, so
// it refuses keys other than add and remove, duplicates, and words that are not strings itself.
func (e *paramEdit) UnmarshalYAML(n *yaml.Node) error {
	at := func(n *yaml.Node, format string, a ...any) error {
		return fmt.Errorf("line %d: %s", n.Line, fmt.Sprintf(format, a...))
	}
	if n.Kind != yaml.MappingNode {
		return at(n, "%s", msgParamShape)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || (k.Value != "add" && k.Value != "remove") {
			return at(k, "%s; got key %s", msgParamShape, Quote(k.Value))
		}
		if seen[k.Value] {
			return at(k, "params: duplicate key %s", Quote(k.Value))
		}
		seen[k.Value] = true
		if v.Kind != yaml.SequenceNode {
			return at(v, "params %s must be a list of words", k.Value)
		}
		words := make([]string, 0, len(v.Content))
		for _, w := range v.Content {
			if w.Kind != yaml.ScalarNode || w.Tag != "!!str" {
				return at(w, "params %s: every word must be a string; quote it", k.Value)
			}
			words = append(words, w.Value)
		}
		if k.Value == "add" {
			e.Add = words
		} else {
			e.Remove = words
		}
	}
	return nil
}

var paramKeyRE = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

// maxWord is the longest word an override may add or remove.
const maxWord = 64

// word checks one word's shape: 1 to 64 bytes of printable ASCII without space. The pack checks
// each list's own form (rules.CheckOverrides).
func word(p, s string) error {
	if s == "" {
		return bad(p, "must not be empty")
	}
	if len(s) > maxWord {
		return bad(p, "is longer than %d bytes: %s", maxWord, Quote(s))
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return bad(p, "must be printable ASCII without spaces: %s", Quote(s))
		}
	}
	return nil
}

func validateOverrides(raw []override, c *Config) error {
	seen := map[string]bool{}
	for i, o := range raw {
		p := idx("overrides", i)
		if err := text(p+".rule", o.Rule, false); err != nil {
			return err
		}
		if !ruleRE.MatchString(o.Rule) {
			return bad(p+".rule", "must be a rule ID of letters, digits, . _ - only: %s", Quote(o.Rule))
		}
		if seen[o.Rule] {
			return bad(p+".rule", "duplicate override for %s; merge them into one", Quote(o.Rule))
		}
		seen[o.Rule] = true
		if o.Severity != "" {
			if err := oneOf(p+".severity", o.Severity, "info", "low", "medium", "high", "off"); err != nil {
				return err
			}
		}
		if o.Severity == "" && len(o.Params) == 0 {
			return bad(p, "set severity or params (or both)")
		}
		var params map[string]ParamEdit
		for _, key := range sortedKeys(o.Params) {
			kp := p + ".params." + key
			if !paramKeyRE.MatchString(key) {
				return bad(p+".params", "key must be a list name of letters only: %s", Quote(key))
			}
			e := o.Params[key]
			if len(e.Add) == 0 && len(e.Remove) == 0 {
				return bad(kp, "list a word to add or remove, or drop the key")
			}
			if err := list(kp+".add", e.Add, false, word); err != nil {
				return err
			}
			if err := list(kp+".remove", e.Remove, false, word); err != nil {
				return err
			}
			for j, w := range e.Remove {
				if slices.Contains(e.Add, w) {
					return bad(idx(kp+".remove", j), "%s is also in add", Quote(w))
				}
			}
			if params == nil {
				params = map[string]ParamEdit{}
			}
			params[key] = ParamEdit(e)
		}
		if err := text(p+".reason", o.Reason, true); err != nil {
			return err
		}
		if strings.TrimSpace(o.Reason) == "" {
			return bad(p+".reason", "is required: say why the rule needs tuning here")
		}
		c.Overrides = append(c.Overrides, Override{Rule: o.Rule, Severity: o.Severity, Params: params, Reason: o.Reason})
	}
	return nil
}

// Quote prints a config string safely: controls become '?', long values are cut on a rune
// boundary (G6). Callers outside the package print override reasons and words with it.
func Quote(s string) string { return quote(s) }
