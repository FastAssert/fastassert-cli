package schemarule

import (
	"errors"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// verdict is what pattern analysis proves about a JSON Schema pattern (ECMA-262, read with Go's
// RE2 parser once the syntax whose meaning differs between the two is refused).
type verdict int

const (
	vBounded      verdict = iota // for paths: a file name, or a pinned directory and no ".."; for URLs: scheme and host pinned
	vNoPrefix                    // no anchored literal prefix pinning a directory (for URLs: scheme and host)
	vDotDot                      // a matching string can contain ".."
	vUnanalysable                // too long, too big, does not parse, or syntax we refuse to read
	vBudget                      // the Check's pattern counter is spent
	vRepeat                      // Go refuses a repeat count (over 1000, nested product over 1000, or min above max)
)

const (
	maxPatternBytes = 1024
	maxPatternInsts = 4096
)

// patternBudget is the instruction counter shared by every pattern of one Check. nil is unlimited.
type patternBudget struct{ left int }

// dotDotIdioms are the negative lookaheads that forbid ".." in the rest of the input. One of them,
// right after "^" or after "^" plus a literal, is the only lookaround we accept. In ECMA "." does
// not match line terminators, so "a\n../.." slips past the first one: a recorded limit.
var dotDotIdioms = [...]string{`(?!.*\.\.)`, `(?![\s\S]*\.\.)`}

// placeholder stands in for a stripped idiom while the pattern is parsed; a pattern that already
// contains it is never stripped.
const placeholder = utf8.MaxRune

// pathPattern judges a pattern on a path-like string. vBounded when no match can contain "/",
// "\" or ".." (a file name: the match is anchored at both ends), or when every match starts
// with an anchored literal that pins a directory (pinsDir) and no match can contain "..". With
// a stripped idiom, only the literal before it is checked for "..": it is in every match, so it
// gives vDotDot.
func pathPattern(p string, b *patternBudget) verdict {
	if len(p) > maxPatternBytes {
		return vUnanalysable
	}
	rest, stripped, headDotDot, repeat := stripIdiom(p)
	if repeat {
		return vRepeat
	}
	re, prog, v := analyse(rest, b)
	if re == nil {
		return v
	}
	if headDotDot {
		return vDotDot
	}
	sep, dotDot := pathWalk(prog)
	if !stripped && !sep {
		if dotDot {
			return vDotDot
		}
		return vBounded
	}
	if lit, _ := anchoredLiteral(re); !pinsDir(lit) {
		return vNoPrefix
	}
	if stripped || !dotDot {
		return vBounded
	}
	return vDotDot
}

// pinsDir reports whether an anchored literal prefix pins a directory. It drops a root form
// (rootLen), then needs some rune other than separators and "." in the text before the last "/"
// or "\". So "/srv/", "data/", `C:\x\` and "file:///srv/" do; "/", "//", "/./", `C:\`, `\\?\C:\`,
// "file:///", "~/" and "/srv" (no separator after it) do not.
func pinsDir(lit []rune) bool {
	s := string(lit)
	s = s[rootLen(s):]
	i := strings.LastIndexAny(s, `/\`)
	return i >= 0 && strings.Trim(s[:i], `/\.`) != ""
}

// rootLen is the length of the root form s starts with (a closed list): "file:" (any case); or
// a device prefix (isDevice), optionally followed by "UNC" (any ASCII case) and a separator; or
// "~" before a separator. Then any run of "/" and "\", then a drive "X:".
func rootLen(s string) int {
	n := 0
	switch {
	case len(s) >= 5 && strings.EqualFold(s[:5], "file:"):
		n = 5
	case isDevice(s):
		n = 4
		if len(s) >= 8 && strings.EqualFold(s[4:7], "unc") && (s[7] == '/' || s[7] == '\\') {
			n = 8
		}
	case strings.HasPrefix(s, "~/"), strings.HasPrefix(s, `~\`):
		n = 1
	}
	for n < len(s) && (s[n] == '/' || s[n] == '\\') {
		n++
	}
	if n+1 < len(s) && s[n+1] == ':' && s[n]|0x20 >= 'a' && s[n]|0x20 <= 'z' {
		n += 2
	}
	return n
}

// isDevice reports whether s starts with one of the device prefixes `\\?\` `\??\` `//?/` `\\.\` `//./`.
func isDevice(s string) bool {
	for _, p := range [...]string{`\\?\`, `\??\`, `//?/`, `\\.\`, `//./`} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// urlPattern judges a pattern on a url-like string: vBounded only when the anchored literal
// prefix pins scheme and host (scheme://host/), or the whole pattern is one anchored literal.
func urlPattern(p string, b *patternBudget) verdict {
	if len(p) > maxPatternBytes {
		return vUnanalysable
	}
	re, _, v := analyse(p, b)
	if re == nil {
		return v
	}
	if lit, whole := anchoredLiteral(re); lit != nil && (whole || hostPinned(string(lit))) {
		return vBounded
	}
	return vNoPrefix
}

// analyse refuses non-portable syntax and parses; a repeat count Go refuses is vRepeat, so the
// finding can name the limit (cli#83). A program whose size estimate is over
// maxPatternInsts is refused without compiling and charged maxPatternInsts+1; otherwise it is
// compiled and charged its real size. It returns a nil tree with the verdict when it refuses.
func analyse(p string, b *patternBudget) (*syntax.Regexp, *syntax.Prog, verdict) {
	if !portable(p) {
		return nil, nil, vUnanalysable
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		if repeatErr(err) {
			return nil, nil, vRepeat
		}
		return nil, nil, vUnanalysable
	}
	if progSize(re) > maxPatternInsts {
		if !b.charge(maxPatternInsts + 1) {
			return nil, nil, vBudget
		}
		return nil, nil, vUnanalysable
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return nil, nil, vUnanalysable
	}
	if !b.charge(len(prog.Inst)) {
		return nil, nil, vBudget
	}
	if len(prog.Inst) > maxPatternInsts {
		return nil, nil, vUnanalysable
	}
	return re, prog, vBounded
}

// repeatErr reports a parse error for a repeat count Go refuses: over 1000, a nested product
// over 1000, or min above max.
func repeatErr(err error) bool {
	var pe *syntax.Error
	return errors.As(err, &pe) && pe.Code == syntax.ErrInvalidRepeatSize
}

// creditPattern decides whether a pattern on a string that is neither a path nor a url counts
// as a constraint (cli#83, A5): only when Go can parse it. vBounded credits it; vRepeat,
// vUnanalysable or vBudget do not. The idiom is stripped first, as for paths. No instruction
// limit: a large parseable pattern is fine for RE2 clients, and refusing it would give a false
// HIGH on an exec parameter (fix round 1, R2); one too large to parse fails Parse (ErrLarge).
// Each pattern is charged its length before it is parsed, so the parse work of one Check is
// bounded.
func creditPattern(p string, b *patternBudget) verdict {
	if !b.charge(max(len(p), 1)) {
		return vBudget
	}
	rest, _, _, repeat := stripIdiom(p)
	if repeat {
		return vRepeat
	}
	if !portable(rest) {
		return vUnanalysable
	}
	if _, err := syntax.Parse(rest, syntax.Perl); err != nil {
		if repeatErr(err) {
			return vRepeat
		}
		return vUnanalysable
	}
	return vBounded
}

// charge takes n from the counter; when n is more than is left, it empties it and reports false.
func (b *patternBudget) charge(n int) bool {
	if b == nil {
		return true
	}
	if n > b.left {
		b.left = 0
		return false
	}
	b.left -= n
	return true
}

// progSizeCap saturates progSize, far above maxPatternInsts.
const progSizeCap = 1 << 30

// progSize is an upper bound on len(syntax.Compile(re.Simplify()).Inst), read from the raw parse
// tree, following the compiler: 2 (Fail and Match) plus nodeSize(re). Saturates at progSizeCap.
// TestProgSizeUpperBound and FuzzPathPattern check the bound against the real compiler.
func progSize(re *syntax.Regexp) int {
	return min(2+nodeSize(re), progSizeCap)
}

// nodeSize: a literal is one instruction per rune; a leaf one; a concatenation the sum of its
// parts plus one (a nop when empty); an alternation the sum plus one fork per branch; a capture,
// star, plus or quest its sub plus two. A repeat {min,max} is k*(sub+1)+1 with k = max, or min+1
// when there is no max: Simplify writes min copies then max-min nested quests, or min-1 copies
// then a plus, or a star.
func nodeSize(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		return max(len(re.Rune), 1)
	case syntax.OpRepeat:
		k := re.Max
		if k < 0 {
			k = re.Min + 1
		}
		sub := nodeSize(re.Sub[0]) + 1
		if k > 0 && sub > progSizeCap/k {
			return progSizeCap
		}
		return k*sub + 1
	case syntax.OpCapture, syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
		return min(nodeSize(re.Sub[0])+2, progSizeCap)
	}
	n := 1 // a leaf, or an empty concatenation's nop
	if re.Op == syntax.OpAlternate {
		n = len(re.Sub)
	}
	for _, s := range re.Sub {
		n = min(n+nodeSize(s), progSizeCap)
	}
	return n
}

// portable reports whether p avoids every construct that is Go-only or means something else in
// ECMA-262: outside a class, flag groups and every lookaround ("(?" other than "(?:" and
// "(?<name>"); a class opened as "[]" or "[^]"; "[:" anywhere inside a class (a POSIX class in
// Go, literal characters in ECMA); and, anywhere, \A \z \Q \C \p \P, \x{...} and digit escapes
// (octal in Go, backreferences in ECMA). Escapes are read in pairs, so "\\p" is a backslash and
// a p. With "[]" and "[^]" refused, a class ends at its first unescaped "]" in both engines.
func portable(p string) bool {
	inClass := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\':
			if i+1 == len(p) {
				return false
			}
			i++
			e := p[i]
			if strings.IndexByte("AzQCpP", e) >= 0 || (e >= '0' && e <= '9') ||
				(e == 'x' && i+1 < len(p) && p[i+1] == '{') {
				return false
			}
		case inClass:
			if c == ']' {
				inClass = false
			} else if c == '[' && i+1 < len(p) && p[i+1] == ':' {
				return false
			}
		case c == '[':
			if strings.HasPrefix(p[i:], "[]") || strings.HasPrefix(p[i:], "[^]") {
				return false
			}
			inClass = true
			if i+1 < len(p) && p[i+1] == '^' {
				i++
			}
		case c == '(':
			if strings.HasPrefix(p[i:], "(?") && !strings.HasPrefix(p[i:], "(?:") && !namedGroup(p[i+2:]) {
				return false
			}
		}
	}
	return true
}

// namedGroup reports whether s, the text after "(?", opens a named group ("<" then a letter),
// rather than a lookbehind.
func namedGroup(s string) bool {
	return len(s) > 1 && s[0] == '<' && (s[1] == '_' || (s[1]|0x20 >= 'a' && s[1]|0x20 <= 'z'))
}

// stripIdiom removes the first unescaped "(?!" when it is a dotDotIdiom on the top-level path of
// every match, right after "^" or "^" plus a literal that does not end in ".". It decides by
// parsing p with the idiom replaced by a placeholder rune: the placeholder must sit in the
// literal that follows the leading "^", so no alternation or repeat can bypass it. Otherwise p
// is returned unchanged and portable refuses its "(?!". headDotDot reports that the literal
// before the idiom contains "..": the idiom guards only what follows it, and that literal is in
// every match. repeat reports that the parse met a repeat count Go refuses: returning p
// unchanged would let portable refuse the "(?!" and hide the repeat limit (cli#83, A4).
func stripIdiom(p string) (rest string, stripped, headDotDot, repeat bool) {
	i := unescapedIndex(p, "(?!")
	if i < 0 || strings.ContainsRune(p, placeholder) {
		return p, false, false, false
	}
	for _, idiom := range dotDotIdioms {
		if !strings.HasPrefix(p[i:], idiom) {
			continue
		}
		head, tail := p[:i], p[i+len(idiom):]
		cand := head + string(placeholder) + tail
		// portable before the parse, as without the idiom: syntax it refuses wins over a repeat
		// count, and a refused pattern never expands Unicode tables (cli#83, fix round 2).
		if !portable(cand) {
			return p, false, false, false
		}
		re, err := syntax.Parse(cand, syntax.Perl)
		if err != nil {
			return p, false, false, repeatErr(err)
		}
		atoms := lead(re, nil)
		if len(atoms) < 2 || atoms[0].Op != syntax.OpBeginText || atoms[1].Op != syntax.OpLiteral ||
			atoms[1].Flags&syntax.FoldCase != 0 {
			return p, false, false, false
		}
		lit := atoms[1].Rune
		for k, r := range lit {
			if r == placeholder {
				if strings.Contains(string(lit[:k]), "..") {
					return head + tail, true, true, false
				}
				if k > 0 && lit[k-1] == '.' {
					return p, false, false, false
				}
				return head + tail, true, false, false
			}
		}
		return p, false, false, false
	}
	return p, false, false, false
}

// unescapedIndex is the index of the first tok in p that does not start inside an escape pair.
func unescapedIndex(p, tok string) int {
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' {
			i++
			continue
		}
		if strings.HasPrefix(p[i:], tok) {
			return i
		}
	}
	return -1
}

// lead flattens the top-level sequence of re: concatenations and captures are opened, anything
// else is one atom. Captures do not change what matches.
func lead(re *syntax.Regexp, out []*syntax.Regexp) []*syntax.Regexp {
	switch re.Op {
	case syntax.OpConcat:
		for _, s := range re.Sub {
			out = lead(s, out)
		}
	case syntax.OpCapture:
		out = lead(re.Sub[0], out)
	default:
		out = append(out, re)
	}
	return out
}

// anchoredLiteral is the literal every match starts with right after "^" (nil when there is
// none), and whether that literal followed by "$" is the whole pattern.
func anchoredLiteral(re *syntax.Regexp) ([]rune, bool) {
	atoms := lead(re, nil)
	if len(atoms) < 2 || atoms[0].Op != syntax.OpBeginText {
		return nil, false
	}
	var lit []rune
	k := 1
	for ; k < len(atoms) && atoms[k].Op == syntax.OpLiteral && atoms[k].Flags&syntax.FoldCase == 0; k++ {
		lit = append(lit, atoms[k].Rune...)
	}
	return lit, lit != nil && k == len(atoms)-1 && atoms[k].Op == syntax.OpEndText
}

// hostPinned reports whether s starts with scheme://host/ as `(?i)^[a-z][a-z0-9+.-]*://[^/?#]+/`.
func hostPinned(s string) bool {
	if s == "" || (s[0]|0x20 < 'a' || s[0]|0x20 > 'z') {
		return false
	}
	i := 1
	for i < len(s) && (s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z' || s[i] >= '0' && s[i] <= '9' || strings.IndexByte("+.-", s[i]) >= 0) {
		i++
	}
	if !strings.HasPrefix(s[i:], "://") {
		return false
	}
	host := s[i+3:]
	j := strings.IndexAny(host, "/?#")
	return j > 0 && host[j] == '/'
}

// dotState tracks ".." in what a path consumed so far: 0 none, 1 last rune was ".", 2 seen "..".
type dotState uint8

// pathWalk walks the program as a product with the dotState automaton and two bits: "begun"
// (EmptyBeginText passed) and "ended" (EmptyEndText passed; runes are dead after it). dotDot: a
// reachable Match in state 2, or one reached without passing both anchors (any prefix or suffix
// may surround the match), admits "..". sep: a reachable rune instruction that matches "/" or
// "\", or a Match or rune reached without the anchors, admits a separator. The visited set is
// (pc, dotState, begun, ended), so the walk is linear in the program. A rune that leads to no
// Match still counts: the answer errs towards "admits".
func pathWalk(prog *syntax.Prog) (sep, dotDot bool) {
	type state struct {
		pc           int
		dots         dotState
		begun, ended bool
	}
	seen := make([]bool, len(prog.Inst)*12)
	var queue []state
	push := func(s state) {
		k := s.pc*12 + int(s.dots)*4
		if s.begun {
			k += 2
		}
		if s.ended {
			k++
		}
		if !seen[k] {
			seen[k] = true
			queue = append(queue, s)
		}
	}
	push(state{pc: prog.Start})
	for len(queue) > 0 && (!sep || !dotDot) {
		s := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		in := &prog.Inst[s.pc]
		switch in.Op {
		case syntax.InstMatch:
			if !s.begun || !s.ended {
				sep, dotDot = true, true
			}
			if s.dots == 2 {
				dotDot = true
			}
		case syntax.InstAlt, syntax.InstAltMatch:
			push(state{int(in.Out), s.dots, s.begun, s.ended})
			push(state{int(in.Arg), s.dots, s.begun, s.ended})
		case syntax.InstCapture, syntax.InstNop:
			push(state{int(in.Out), s.dots, s.begun, s.ended})
		case syntax.InstEmptyWidth:
			begun := s.begun || in.Arg&uint32(syntax.EmptyBeginText) != 0
			ended := s.ended || in.Arg&uint32(syntax.EmptyEndText) != 0
			push(state{int(in.Out), s.dots, begun, ended})
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			if s.ended {
				continue
			}
			if !s.begun {
				sep, dotDot = true, true // unanchored at the start: any prefix may precede
			}
			if in.MatchRune('/') || in.MatchRune('\\') {
				sep = true
			}
			if in.MatchRune('.') {
				push(state{int(in.Out), min(s.dots+1, 2), s.begun, false})
			}
			if matchesNonDot(in) {
				next := dotState(0)
				if s.dots == 2 {
					next = 2
				}
				push(state{int(in.Out), next, s.begun, false})
			}
		}
	}
	return sep, dotDot
}

// matchesNonDot reports whether a rune instruction matches some rune other than ".".
func matchesNonDot(in *syntax.Inst) bool {
	r := in.Rune
	switch in.Op {
	case syntax.InstRune1:
		return r[0] != '.'
	case syntax.InstRune:
		onlyDot := (len(r) == 1 && r[0] == '.') || (len(r) == 2 && r[0] == '.' && r[1] == '.')
		return !onlyDot
	}
	return true
}
