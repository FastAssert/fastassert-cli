// Package encode is the one place that makes untrusted strings safe to print: on a terminal,
// in GitHub workflow commands and in JSON.
package encode

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Text makes s safe for terminal and stderr text. It is lossy on purpose and for display only.
// Every rune invisible reports becomes \uXXXX (\UXXXXXXXX above U+FFFF), every
// "##[" becomes "##\u005b", and a "::" after any leading spaces becomes "\u003a:". Apply it to each whole line.
func Text(s string) string {
	var b strings.Builder
	for _, r := range s {
		if invisible(r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
			continue
		}
		b.WriteRune(r)
	}
	out := strings.ReplaceAll(b.String(), "##[", `##\u005b`)
	// The runner trims leading whitespace before looking for "::", so rewrite after any spaces.
	rest := strings.TrimLeft(out, " ")
	if strings.HasPrefix(rest, "::") {
		i := len(out) - len(rest)
		out = out[:i] + `\u003a` + out[i+1:]
	}
	return out
}

// invisible reports whether r is escaped rather than shown: a control or format (Cf) rune, an
// invalid-UTF-8 rune, a non-ASCII space, any rune of the tag block (its unassigned ones are Cn),
// or a variation selector: the hidden channels cli#56 reports. Text and JSON share it.
func invisible(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError || (r > 0x7f && unicode.IsSpace(r)) ||
		(r >= 0xe0000 && r <= 0xe007f) || unicode.Is(unicode.Variation_Selector, r)
}

// JSON returns the compact json.Marshal encoding of v with every "##[" rewritten as the JSON
// escape "##\u005b", and every invisible rune but U+FFFD (Marshal's stand-in for invalid UTF-8)
// as \uXXXX, a UTF-16 surrogate pair above U+FFFF, so the output decodes to the same value.
// Compact only; never MarshalIndent. Both rewrites are safe because '#' and every non-ASCII
// rune occur only inside strings in compact Marshal output.
func JSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	b = bytes.ReplaceAll(b, []byte("##["), []byte(`##\u005b`))
	if !bytes.ContainsFunc(b, func(r rune) bool { return invisible(r) && r != utf8.RuneError }) {
		return b, nil
	}
	var out bytes.Buffer
	for _, r := range string(b) {
		if !invisible(r) || r == utf8.RuneError {
			out.WriteRune(r)
			continue
		}
		if r > 0xFFFF {
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
			continue
		}
		fmt.Fprintf(&out, `\u%04x`, r)
	}
	return out.Bytes(), nil
}

// CommandKind is a GitHub workflow annotation command. The set is closed.
type CommandKind string

// The annotation commands Command accepts.
const (
	Error   CommandKind = "error"
	Warning CommandKind = "warning"
	Notice  CommandKind = "notice"
)

// CommandProps are the optional properties of an annotation. Empty ones are omitted.
type CommandProps struct{ File, Title string }

var commandEscaper = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
var propEscaper = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")

// Command returns one GitHub workflow command line, "::kind file=..,title=..::msg", with no trailing newline.
// The message and properties pass through Text first, then are percent-encoded as the runner expects.
// It panics when kind is not Error, Warning or Notice.
//
// Callers redact (secrets.Redact) before Command, never after: Command percent-encodes, and a
// redaction boundary covers one level of escaping only, so a token escaped twice (a location
// escaped into a location, then here) would no longer be found.
func Command(k CommandKind, p CommandProps, msg string) string {
	switch k {
	case Error, Warning, Notice:
	default:
		panic("encode: unknown command kind " + strconv.Quote(string(k)))
	}
	var b strings.Builder
	b.WriteString("::" + string(k))
	sep := " "
	if p.File != "" {
		b.WriteString(sep + "file=" + propEscaper.Replace(Text(p.File)))
		sep = ","
	}
	if p.Title != "" {
		b.WriteString(sep + "title=" + propEscaper.Replace(Text(p.Title)))
	}
	b.WriteString("::" + commandEscaper.Replace(Text(msg)))
	return b.String()
}

// Summary returns s as an inline Markdown code span: one line, "://" defanged to "[:]//", and a backtick
// fence longer than any backtick run inside. It is not table-safe (the pipe is not escaped).
func Summary(s string) string {
	s = strings.ReplaceAll(Text(s), "://", "[:]//")
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if s == "" || s[0] == '`' || s[len(s)-1] == '`' {
		s = " " + s + " "
	}
	return fence + s + fence
}

// StopCommands returns the workflow commands that stop and resume command processing, around a fresh
// random token (128 bits) that untrusted output cannot guess.
func StopCommands() (begin, end string) {
	tok := rand.Text()
	return "::stop-commands::" + tok, "::" + tok + "::"
}
