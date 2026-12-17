package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/encode"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
)

// commandNames are the CLI's commands, sorted: the did-you-mean choices for a command (D7).
var commandNames = []string{"audit", "dump", "help", "lock", "surface", "version"}

// label prints one stderr line: prefix, then the formatted text with known secrets redacted
// and the whole of it escaped for the terminal, so a newline in an argument stays on the line.
// Untrusted strings in a's values must already be %q-quoted (and cut with cutEcho). On a
// colorStderr the prefix alone is painted, after the text is encoded (cli#109, paintLabel).
func label(w io.Writer, prefix, format string, a ...any) {
	_, _ = fmt.Fprintf(w, "%s%s\n", paintLabel(w, prefix), encode.Text(secrets.Redact(fmt.Sprintf(format, a...))))
}

// hintf prints a "hint: " line: the next command to run, or a did-you-mean (cli#105, D5).
func hintf(w io.Writer, format string, a ...any) { label(w, "hint: ", format, a...) }

// notef prints a "note: " line: information on a run that continues or exits 0 (D5).
func notef(w io.Writer, format string, a ...any) { label(w, "note: ", format, a...) }

// usageError prints "error: " and the message, then a hint: hint, or by default the command's
// help (the top-level help when cmd is ""). It returns 2, the usage-error exit code (D6).
func usageError(stderr io.Writer, cmd, hint, format string, a ...any) int {
	say(stderr, format, a...)
	if hint == "" {
		hint = helpHint(cmd)
	}
	hintf(stderr, "%s", hint)
	return 2
}

// helpHint is the default hint of a usage error: where the command's help is.
func helpHint(cmd string) string {
	if cmd == "" {
		return "run fastassert --help"
	}
	return "run fastassert " + cmd + " --help"
}

// unknownCommand reports an unknown command name, with a did-you-mean when one is close.
func unknownCommand(stderr io.Writer, name string) int {
	hint := ""
	if s := suggest(name, commandNames); s != "" {
		hint = "did you mean " + s + "?"
	}
	return usageError(stderr, "", hint, "unknown command %q", cutEcho(name))
}

// plainName reports whether s is 1 to maxEchoRunes bytes of ASCII a-z, 0-9 and '-', with no
// '-' first or last: a name that needs no quoting to be read safely, and the only input
// suggest considers. "-" and "--" are not plain (outside review, finding 5).
func plainName(s string) bool {
	if s == "" || len(s) > maxEchoRunes || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// echoArg is an argv token as an error echoes it: as is when it is a plain name (plainName:
// ASCII [a-z0-9-], 1 to 64 bytes, no '-' first or last), else cut with cutEcho and %q-quoted
// (G-B3).
func echoArg(s string) string {
	if plainName(s) {
		return s
	}
	return strconv.Quote(cutEcho(s))
}

// suggest returns the choice closest to in (D7, revised by the controller in fix round 1). A
// choice matches when its optimal-string-alignment distance from in is at most 1 for an input
// of up to 4 bytes, or at most 2 from 5 bytes; or when in, of at least 2 bytes, is a prefix of
// that choice alone, which counts as distance 0. The smallest distance wins, then the first
// choice in sorted order. A choice equal to in is never suggested, and input that is not a
// plain name (including empty or over maxEchoRunes bytes) gets no suggestion; nor does input
// that starts with "-", which is a flag, never a name (Task 2 review, M1).
func suggest(in string, choices []string) string {
	if !plainName(in) || strings.HasPrefix(in, "-") {
		return ""
	}
	limit := 1
	if len(in) >= 5 {
		limit = 2
	}
	prefixed := ""
	if len(in) >= 2 {
		n := 0
		for _, c := range choices {
			if c != in && strings.HasPrefix(c, in) {
				n++
				prefixed = c
			}
		}
		if n != 1 {
			prefixed = ""
		}
	}
	best, bestD := "", limit+1
	for _, c := range slices.Sorted(slices.Values(choices)) {
		if c == in {
			continue
		}
		d := osaDistance(in, c)
		if c == prefixed {
			d = 0
		}
		if d <= limit && d < bestD {
			best, bestD = c, d
		}
	}
	return best
}

// osaDistance is the optimal-string-alignment (restricted Damerau-Levenshtein) distance between
// a and b by byte: insertions, deletions, substitutions and adjacent transpositions cost 1.
func osaDistance(a, b string) int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
}

// Go's flag error texts (flag.go in Go 1.26); TestFlagErrorGoText pins each one.
const (
	goUndefined   = "flag provided but not defined: -"
	goNeedsArg    = "flag needs an argument: -"
	goInvalid     = "invalid value "
	goInvalidBool = "invalid boolean value "
	goBoolFlag    = "invalid boolean flag "
	goBadSyntax   = "bad flag syntax: "
)

// flagError translates an error of fs.Parse(args) into our message and hint (D8). The message
// has no label: callers print it with say. Every argv text in it is redacted, cut and quoted
// (G-B3); the hint is "" when there is nothing specific to add.
func flagError(cmd string, fs *flag.FlagSet, args []string, err error) (msg, hint string) {
	s := err.Error()
	switch {
	case strings.HasPrefix(s, goUndefined):
		name := s[len(goUndefined):]
		msg = "unknown flag " + echoFlag(name)
		if len(name) == 1 && strings.HasPrefix(badToken(fs, args), "--") {
			// The dashes typed (final review, finding 9), under echoFlag's quoting rule.
			msg = "unknown flag " + echoDashed("--", name)
		}
		if y := suggest(name, flagChoices(fs)); y != "" {
			return msg, "did you mean --" + y + "?"
		}
		return msg, helpHint(cmd)
	case strings.HasPrefix(s, goNeedsArg):
		name := s[len(goNeedsArg):]
		if name == "f" {
			return "-f, --format needs a value", ""
		}
		return echoFlag(name) + " needs a value", ""
	case strings.HasPrefix(s, goInvalidBool):
		if m, ok := invalidValue(s[len(goInvalidBool):], " for -"); ok {
			return m, ""
		}
	case strings.HasPrefix(s, goInvalid):
		if m, ok := invalidValue(s[len(goInvalid):], " for flag -"); ok {
			return m, ""
		}
	case strings.HasPrefix(s, goBoolFlag):
		if name, reason, ok := strings.Cut(s[len(goBoolFlag):], ": "); ok {
			return echoFlag(name) + ": " + cutRunes(secrets.Redact(reason), 4*maxEchoRunes), ""
		}
	case strings.HasPrefix(s, goBadSyntax):
		return "bad flag syntax: " + echoArg(s[len(goBadSyntax):]), helpHint(cmd)
	}
	return cutRunes(secrets.Redact(s), 4*maxEchoRunes), helpHint(cmd)
}

// badToken is the argv token fs.Parse(args) stopped at: Parse consumes the token it fails on,
// so it is the one just before fs.Args(). It is "" when that cannot be told.
func badToken(fs *flag.FlagSet, args []string) string {
	i := len(args) - len(fs.Args()) - 1
	if i < 0 || i >= len(args) {
		return ""
	}
	return args[i]
}

// invalidValue translates the rest of an invalid-value error, `"v"<sep>name: reason`, into
// `--name: invalid value "v": reason`. The value is read with strconv.QuotedPrefix, because it
// may itself hold sep; it is cut to maxEchoRunes runes, as is any copy of it in the reason.
func invalidValue(rest, sep string) (string, bool) {
	q, err := strconv.QuotedPrefix(rest)
	if err != nil {
		return "", false
	}
	v, err := strconv.Unquote(q)
	if err != nil || !strings.HasPrefix(rest[len(q):], sep) {
		return "", false
	}
	name, reason, ok := strings.Cut(rest[len(q)+len(sep):], ": ")
	if !ok {
		return "", false
	}
	cut := strconv.Quote(cutEcho(v))
	reason = strings.ReplaceAll(reason, q, cut)
	if v != "" {
		reason = strings.ReplaceAll(reason, v, cutEcho(v))
	}
	// Redact before the cut, so a token across the cut prints in no part (outside review, 1).
	return echoFlag(name) + ": invalid value " + cut + ": " + cutRunes(secrets.Redact(reason), 4*maxEchoRunes), true
}

// echoFlag is a flag name as typed on the command line: "-x" for one letter, else "--name";
// a name that is not plain is cut and quoted with its dashes.
func echoFlag(name string) string {
	if len(name) == 1 {
		return echoDashed("-", name)
	}
	return echoDashed("--", name)
}

// echoDashed is dashes and name as an error echoes them: as is when name is a plain name, else
// the whole of it cut with cutEcho and %q-quoted.
func echoDashed(dashes, name string) string {
	if plainName(name) {
		return dashes + name
	}
	return strconv.Quote(cutEcho(dashes + name))
}

// flagChoices are fs's flag names, the did-you-mean choices for a flag; "f" is left out (D7).
func flagChoices(fs *flag.FlagSet) []string {
	var names []string
	fs.VisitAll(func(f *flag.Flag) {
		if f.Name != "f" {
			names = append(names, f.Name)
		}
	})
	return names
}

// parseFailure prints a flag parse error of cmd as "error:" and one "hint:" line, by default
// the command's help, and returns 2.
func parseFailure(stderr io.Writer, cmd string, fs *flag.FlagSet, args []string, err error) int {
	msg, hint := flagError(cmd, fs, args, err)
	return usageError(stderr, cmd, hint, "%s", msg)
}
