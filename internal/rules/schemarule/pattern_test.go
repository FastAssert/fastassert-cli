package schemarule

import (
	"fmt"
	"math/rand/v2"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
)

func (v verdict) String() string {
	switch v {
	case vBounded:
		return "vBounded"
	case vNoPrefix:
		return "vNoPrefix"
	case vDotDot:
		return "vDotDot"
	case vUnanalysable:
		return "vUnanalysable"
	case vBudget:
		return "vBudget"
	case vRepeat:
		return "vRepeat"
	}
	return "verdict(?)"
}

var pathRows = []struct {
	p    string
	want verdict
}{
	// The plan's table.
	{``, vNoPrefix},
	{`.*`, vNoPrefix},
	{`/srv/data/.*`, vNoPrefix},
	{`^/srv/data/.*`, vDotDot},
	{`^/srv/data/[A-Z].*`, vDotDot},
	{`^/srv/data/[a-z]{3,}/.*`, vDotDot},
	{`^/srv/data/\d+/.*$`, vDotDot},
	{`^/srv/data/[a-z]+$`, vBounded},
	{`^/srv/data/([a-z]+/)*[a-z]+$`, vBounded},
	{`^/srv/data/[a-z.]+$`, vDotDot},
	{`^/srv/data/(?!.*\.\.)[a-z./]+$`, vBounded},
	{`^(?!.*\.\.)/srv/data/.*$`, vBounded},
	{`^(?i)/srv/.*`, vUnanalysable},
	{`^/srv/[^]+$`, vUnanalysable},
	{`^/srv/(?=x)`, vUnanalysable},
	{strings.Repeat("a", 1025), vUnanalysable},
	{`^/srv/data/[`, vUnanalysable},
	// A5: the end anchor must be on every path to Match.
	{`^/srv/data/[a-z]+(?:$|/)`, vDotDot},
	{`^/srv/data/[a-z]+(?:$|)`, vDotDot},
	// A15: a bounded repeat is fine while the program stays small.
	{`^/srv/data/[a-z0-9_-]{1,255}$`, vBounded},
	// Fix round 1: typical bounded shapes stay under the pre-compile size estimate.
	{`^/srv/data/[a-z0-9_-]{1,1000}$`, vBounded},
	{`^/srv/data/[a-z0-9_-]{1,64}(?:/[a-z0-9_-]{1,64}){0,8}$`, vBounded},
	{`^/home/[a-z_][a-z0-9_-]{0,31}/[a-z0-9_-]{1,255}$`, vBounded},
	{`^/srv/data/(?:[a-z0-9_-]{1,64}/){0,15}[a-z0-9_-]{1,64}$`, vBounded},
	{`^/srv/data/(?:[a-z0-9_-]{1,64}/){0,16}[a-z0-9_-]{1,64}$`, vRepeat}, // Go: nested repeat over 1000 (cli#83)
	// cli#83: Go's repeat limit has its own verdict, also behind the dotdot idiom (A4).
	{`^/srv/data/[a-z]{1,1001}$`, vRepeat},
	{`^/srv/data/[a-z]{2,1}$`, vRepeat},
	{`^/srv/data/(?!.*\.\.)[a-z./]{1,1001}$`, vRepeat},
	// Fix round 2: portable is checked before the idiom's parse.
	{`^/srv/data/(?!.*\.\.)\p{L}{1,1001}$`, vUnanalysable},
	{`(?i)^/srv/data/(?!.*\.\.)[a-z]{1,1001}$`, vUnanalysable},
	{`^/srv/(?<=v)data/(?!.*\.\.)[a-z]{1,1001}$`, vUnanalysable},
	{`^/srv/data/[a-z0-9_-]{1,255}\.[a-z]{1,8}$`, vBounded},
	{`^/srv/data/[a-z0-9_-]{2,}$`, vBounded},
	// Fix round 1: a literal head that contains ".." is in every match.
	{`^/a/\.\./(?!.*\.\.)[a-z]+$`, vDotDot},
	{`^/a/\.\.(?![\s\S]*\.\.)/[a-z]+$`, vDotDot},
	{`^/a/\.(?!.*\.\.)[a-z]+$`, vUnanalysable}, // head ends in '.'
	// Fix round 1: "[:" anywhere inside a class is a POSIX class in Go, literal in ECMA.
	{`^/srv/data/[a[:punct:]]+$`, vUnanalysable},
	{`^/srv/data/[^a[:alpha:]]+$`, vUnanalysable},
	{`^/srv/data/[a\[:]+$`, vBounded}, // escaped [ is literal in both
	{`^/srv/data/:[a-z]+$`, vBounded},
	// Inside a class, "(?" is literal in both engines.
	{`^/srv/data/[(?a-z]+$`, vBounded},
	{`^/srv/data/[(?!.*\.\.)]+$`, vDotDot},
	// A11: more Go-only or meaning-changing syntax.
	{`\A/srv/data/[a-z]+$`, vUnanalysable},
	{`^/srv/data/[a-z]+\z`, vUnanalysable},
	{`^\Q/srv/data/\E[a-z]+$`, vUnanalysable},
	{`^/srv/data/\C+$`, vUnanalysable},
	{`^/srv/data/[[:alpha:]]+$`, vUnanalysable},
	{`^/srv/data/\pL+$`, vUnanalysable},
	{`^/srv/data/\p{L}+$`, vUnanalysable},
	{`^/srv/data/\PL+$`, vUnanalysable},
	{`^/srv/data/(?P<n>[a-z]+)$`, vUnanalysable},
	{`(?m)^/srv/data/[a-z]+$`, vUnanalysable},
	{`(?s)^/srv/data/[a-z]+$`, vUnanalysable},
	{`(?U)^/srv/data/[a-z]+$`, vUnanalysable},
	{`^/srv/data/(?-s:.)+$`, vUnanalysable},
	{`^/srv/(?<=v)data/[a-z]+$`, vUnanalysable},
	{`^/srv/(?<!x)data/[a-z]+$`, vUnanalysable},
	{`^/srv/data/(?!x)[a-z]+$`, vUnanalysable},
	// Extra meaning-changing syntax: ECMA [] matches nothing, \x{..} and \1 differ.
	{`^/srv/data/[]a]+$`, vUnanalysable},
	{`^/srv/data/\x{2e}+$`, vUnanalysable},
	{`^/srv/(data)/\1$`, vUnanalysable},
	{`^/srv/data/\12$`, vUnanalysable},
	// Escapes are read in pairs: an escaped backslash before p, z or a paren is not a token.
	{`^C:\\pub\\[a-z]+$`, vBounded},
	{`^/srv/\(?i[a-z]+$`, vBounded},
	{`^/srv/data\\z/[a-z]+$`, vBounded},
	// Named groups are the same in ECMA and Go.
	{`^/srv/data/(?<n>[a-z]+)$`, vBounded},
	// A11: idiom strip is mechanical.
	{`^/srv/data(?![\s\S]*\.\.)/.*$`, vBounded},
	{`^/srv/data.(?!.*\.\.)\./x`, vUnanalysable},     // head literal ends in '.'
	{`^/srv/[a-z]+(?!.*\.\.)/x`, vUnanalysable},      // head is not ^ + literal
	{`/srv/(?!.*\.\.)[a-z]+$`, vUnanalysable},        // head has no ^
	{`^(?!.*\.\.)(?!.*\.\.)/srv/.*$`, vUnanalysable}, // only one idiom is stripped
	{`^(?!.*\.\.).*$`, vNoPrefix},                    // stripped, still no prefix
	// The idiom covers only its own branch: a top-level | in the tail keeps it unstrippable.
	{`^/srv/(?!.*\.\.)a|.*`, vUnanalysable},
	{`^/srv/(?!.*\.\.)ab|ac`, vUnanalysable},
	{`^/srv/(?!.*\.\.)(?:a|b)/x$`, vBounded},
	{`^/srv/(?!.*\.\.)[|]+$`, vBounded},
	{`^/srv/(?!.*\.\.)\|$`, vBounded},
	{`^/srv/data/(?!.*\.\.)\.[a-z]+$`, vBounded}, // head ends in '/', tail may start with '.'
	{`^/srv/data/(?!.*\.\.)[a-z./]+|^/etc/.*`, vUnanalysable},
	// A11: captures are unwrapped while reading the prefix; an alternation is not a prefix.
	{`^(/srv/data/)[a-z]+$`, vBounded},
	{`(^/srv/data/[a-z]+$)`, vBounded},
	{`^(/srv/data|tmp)/[a-z]+$`, vNoPrefix},
	{`^(?:/srv/data/|/tmp/).*$`, vNoPrefix}, // Go factors the common "/", which pins no directory (F7b)
	{`^/srv/data|/etc`, vNoPrefix},
	// Dots in the literal prefix count, and "." alone is fine.
	{`^/srv/..$`, vDotDot},
	{`^/srv/\.\.`, vDotDot},
	{`^/srv/\.[a-z]+$`, vBounded},
	{`^/srv/[a-z]+\.[a-z]+$`, vBounded},
	{`^/srv/[a-z]+\.\.?[a-z]+$`, vDotDot},
	{`^/srv/data/[a-z]+$|^/srv/x/.*`, vNoPrefix}, // a top-level alternation is no prefix
	{`^/srv/(?:data/[a-z]+$|x/.*)`, vDotDot},
	{`^/srv/(?:data/[a-z]+$|x/[a-z]+$)`, vBounded},
	{`^/srv/data/a$`, vBounded},
	{`^/srv/data/[^/]+$`, vDotDot},
	{`^/srv/data/[^.]+$`, vBounded},
	{`^/srv/data/\w+$`, vBounded},
	{`^/srv/data/\S+$`, vDotDot},
	{`^/srv/data/[a-z]+\b`, vDotDot},
	{`^/srv/data/[a-z]+$x`, vBounded}, // nothing after $ can match: still no ".."
	// Final review F7a: a match that can hold no "/", "\" or ".." is a safe file name.
	{`^[a-z0-9_-]+$`, vBounded},
	{`^[\w-]+\.txt$`, vBounded}, // \w has no "."
	{`^[a-z0-9_-]{1,64}(?:\.[a-z]{1,8})?$`, vBounded},
	{`^(?:[a-z]+)$`, vBounded},
	{`^[a-z.]+$`, vDotDot},
	{`^[\w.-]+$`, vDotDot},
	{`^[a-z]+\.\.[a-z]+$`, vDotDot},
	{`^[a-z\\]+$`, vNoPrefix}, // a backslash separator
	{`^[^/]+$`, vNoPrefix},    // admits "\" and ".."
	{`^\S+$`, vNoPrefix},
	{`[a-z]+`, vNoPrefix},  // not anchored: anything may surround the match
	{`^[a-z]+`, vNoPrefix}, // no end anchor
	{`[a-z]+$`, vNoPrefix}, // no start anchor
	{`^[a-z]+$|^[a-z]+/x$`, vNoPrefix},
	{`^[a-z]+$|[a-z]+`, vNoPrefix},
	{`^[a-z]+(/[a-z]+)*$`, vNoPrefix}, // can hold "/", no prefix
	{`^$`, vBounded},
	// Final review F7b: a literal prefix pins a directory only through its last separator,
	// and that directory must be more than a root.
	{`^/[a-z/]+$`, vNoPrefix},
	{`^//[a-z/]+$`, vNoPrefix},
	{`^/\./[a-z/]+$`, vNoPrefix},
	{`^C:\\[a-z\\]+$`, vNoPrefix},
	{`^/srv[a-z/]*$`, vNoPrefix},     // "/srv" is not followed by a separator
	{`^/srv/data[a-z/]*$`, vBounded}, // under "/srv/"
	{`^\./data/[a-z/]+$`, vBounded},
	{`^data/[a-z/]+$`, vBounded},
	{`^/srv/data/[a-z/]+$`, vBounded},
	{`^/tmp/[a-z/.]+$`, vDotDot},
	// cli#61: root forms pin nothing
	{`^\\\\\?\\[a-z\\]+$`, vNoPrefix},
	{`^\\\?\?\\[a-z\\]+$`, vNoPrefix},
	{`^//\?/[a-z/]+$`, vNoPrefix},
	{`^file:///[a-z/]+$`, vNoPrefix},
	{`^FILE:///[a-z/]+$`, vNoPrefix},
	{`^file:/[a-z/]+$`, vNoPrefix},
	{`^\\\\\?\\.*$`, vNoPrefix},
	{`^file:///.*$`, vNoPrefix},
	{`^\\\\\?\\C:\\[a-z\\]+$`, vNoPrefix},
	{`^file:///C:/[a-z/]+$`, vNoPrefix},
	{`^~/[a-z/]+$`, vNoPrefix},
	{`^~\\[a-z\\]+$`, vNoPrefix},
	{`^C:[a-z\\]+$`, vNoPrefix},
	{`^\\\\\?\\C:\\srv\\data\\[a-z\\]+$`, vBounded},
	{`^\\\?\?\\C:\\srv\\[a-z\\]+$`, vBounded},
	{`^//\?/srv/[a-z/]+$`, vBounded},
	{`^file:///srv/data/[a-z/]+$`, vBounded},
	{`^file:///srv/data/.*$`, vDotDot},
	{`^~/data/[a-z/]+$`, vBounded},
	{`^file://localhost/[a-z/]+$`, vBounded},
	{`^\\\\\?\\UNC\\[a-z\\]+$`, vNoPrefix},
	{`^\\\\\?\\UNC\\srv1\\share\\[a-z\\]+$`, vBounded},
	{`^//\?/UNC/[a-z/]+$`, vNoPrefix},
	{`^\\\\\.\\UNC\\[a-z\\]+$`, vNoPrefix},
	{`^//\./UNC/[a-z/]+$`, vNoPrefix},
	{`^\\\\\.\\C:\\[a-z\\]+$`, vNoPrefix},
	{`^//\./C:/[a-z/]+$`, vNoPrefix},
	{`^\\\\\.\\pipe\\[a-z]+$`, vBounded},
}

func TestPathPattern(t *testing.T) {
	for _, c := range pathRows {
		if got := pathPattern(c.p, nil); got != c.want {
			t.Errorf("pathPattern(%q) = %v, want %v", c.p, got, c.want)
		}
	}
}

func TestURLPattern(t *testing.T) {
	for _, c := range []struct {
		p    string
		want verdict
	}{
		{`^https://api\.example\.com/`, vBounded},
		{`^https://api\.example\.com`, vNoPrefix}, // admits .evil.com
		{`^https://`, vNoPrefix},
		{`^https://a\.com/x$`, vBounded},
		{`https://a\.com/`, vNoPrefix},
		// A11: the scheme is matched case-insensitively; rejections apply.
		{`^HTTPS://api\.example\.com/`, vBounded},
		{`^(?i)https://api\.example\.com/`, vUnanalysable},
		{`^https://api\.example\.com/[`, vUnanalysable},
		{`^https://api\.example\.com/(?=x)`, vUnanalysable},
		{`^https://api\.example\.com/(?!.*\.\.)`, vUnanalysable},
		{strings.Repeat("a", 1025), vUnanalysable},
		// A11: a host pattern with an alternation is no prefix (recorded, cli#21 sample).
		{`^(api|www)\.example\.com$`, vNoPrefix},
		// A whole literal anchored at both ends is bounded.
		{`^api\.example\.com$`, vBounded},
		{`^(https://a\.com/)[a-z]+$`, vBounded},
		{`^https://a\.com?/`, vNoPrefix},
		{`^https?://a\.com/`, vNoPrefix},                 // recorded limit
		{`^https://api\.example\.com(/.*)?$`, vNoPrefix}, // recorded limit
		{`^1http://a\.com/`, vNoPrefix},
		{`^https://a\.com?x/`, vNoPrefix},
		{`^https://a\.com#/`, vNoPrefix},
		{`^h+ttp://a\.com/`, vNoPrefix},
		{`^https:///`, vNoPrefix},
		{`^git\+ssh\.v-1://h/`, vBounded},
		{`^git+ssh://h/`, vNoPrefix}, // + is a quantifier here
		{``, vNoPrefix},
	} {
		if got := urlPattern(c.p, nil); got != c.want {
			t.Errorf("urlPattern(%q) = %v, want %v", c.p, got, c.want)
		}
	}
}

// bigProgram is under 1024 bytes but compiles to far more than 4,096 instructions.
func bigProgram() string {
	p := `^/srv/`
	for len(p)+len(`[a-z]{1000}`) <= 1024 {
		p += `[a-z]{1000}`
	}
	return p
}

func TestPatternBudget(t *testing.T) {
	ok := `^/srv/data/[a-z]+$`

	b := &patternBudget{left: 1}
	if got := pathPattern(ok, b); got != vBudget || b.left != 0 {
		t.Fatalf("small budget: got %v, left %d; want vBudget, 0", got, b.left)
	}
	if got := urlPattern(`^https://a\.com/`, b); got != vBudget {
		t.Fatalf("spent budget, url: got %v, want vBudget", got)
	}

	b = &patternBudget{left: 1_000}
	if got := pathPattern(ok, b); got != vBounded {
		t.Fatalf("got %v, want vBounded", got)
	}
	spent := 1_000 - b.left
	if spent <= 0 || spent > 100 {
		t.Fatalf("charged %d instructions for a tiny pattern", spent)
	}

	// A rejected-by-text pattern costs nothing.
	b = &patternBudget{left: 1_000}
	if got := pathPattern(`^(?i)/srv/.*`, b); got != vUnanalysable || b.left != 1_000 {
		t.Fatalf("got %v, left %d; want vUnanalysable, 1000", got, b.left)
	}

	// A program estimated over 4,096 instructions is refused before Compile and charged 4,097.
	b = &patternBudget{left: 2_000_000}
	if got := pathPattern(bigProgram(), b); got != vUnanalysable {
		t.Fatalf("big program: got %v, want vUnanalysable", got)
	}
	if spent := 2_000_000 - b.left; spent != maxPatternInsts+1 {
		t.Fatalf("big program charged %d, want %d", spent, maxPatternInsts+1)
	}
	b = &patternBudget{left: 100}
	if got := pathPattern(bigProgram(), b); got != vBudget || b.left != 0 {
		t.Fatalf("big program, small budget: got %v, left %d", got, b.left)
	}
	if got := urlPattern(`^https://a\.com/`+bigProgram()[6:], nil); got != vUnanalysable {
		t.Fatalf("big url program: got %v, want vUnanalysable", got)
	}
}

// TestPatternCost pins the cost deterministically: a refused program never reaches Compile
// (its charge is exactly 4,097), and an analysed one is charged its real size, at most 4,096.
// Wall clock is only a loose sanity bound (best of 3 under 1 s): with the estimate, the
// heaviest shapes took 5-35 ms under -race before it, and microseconds after.
func TestPatternCost(t *testing.T) {
	for _, c := range []struct {
		name   string
		p      string
		charge int // -1: analysed, charged its real size (1..4096)
	}{
		{"unicode-classes", strings.Repeat(`\pL{100}`, 128), 0},
		{"big-program", bigProgram(), maxPatternInsts + 1},
		{"alternation-repeat", fill(`(?:ab|cd|ef|gh|ij|kl|mn|op|qr|st|uv|wx|yz){1000}`), maxPatternInsts + 1},
		{"alternation-ladder", fill(`(?:a|b.|c..|d...|e....|f.....|g......){1000}`), maxPatternInsts + 1},
		{"dot-repeat", fill(`(?:\.[a-z]){500}`), maxPatternInsts + 1},
		{"nested-repeat", `^/srv/(?:(?:[a-z]{10}){10}){10}$`, -1},
		{"bounded-1024", `^/srv/` + strings.Repeat(`[a-z]/`, 169), -1},
		{"bounded-255", `^/srv/data/[a-z0-9_-]{1,255}$`, -1},
	} {
		if len(c.p) > 1024 {
			t.Fatalf("%s: %d bytes", c.name, len(c.p))
		}
		for _, fn := range []func(string, *patternBudget) verdict{pathPattern, urlPattern} {
			b := &patternBudget{left: 1_000_000}
			v := fn(c.p, b)
			spent := 1_000_000 - b.left
			switch {
			case c.charge >= 0 && spent != c.charge:
				t.Errorf("%s: charged %d (%v), want %d", c.name, spent, v, c.charge)
			case c.charge < 0 && (spent < 1 || spent > maxPatternInsts || v == vUnanalysable):
				t.Errorf("%s: charged %d (%v), want an analysed program", c.name, spent, v)
			}
		}
		best := time.Hour
		for range 3 {
			start := time.Now()
			pathPattern(c.p, nil)
			urlPattern(c.p, nil)
			best = min(best, time.Since(start))
		}
		if best > time.Second {
			t.Errorf("%s: best of 3 took %v", c.name, best)
		}
	}
}

// TestProgSizeUpperBound: the pre-compile estimate is never below the compiled size, over the
// table rows and random patterns.
func TestProgSizeUpperBound(t *testing.T) {
	var ps []string
	for _, c := range pathRows {
		ps = append(ps, c.p)
	}
	rng := rand.New(rand.NewPCG(54, 4)) //nolint:gosec // G404: a seeded, reproducible test generator, not security randomness
	for range 20_000 {
		ps = append(ps, randPattern(rng, 4))
	}
	checked := 0
	for _, p := range ps {
		if checkProgSize(t, p) {
			checked++
		}
	}
	if checked < 10_000 {
		t.Fatalf("only %d patterns parsed", checked)
	}
}

// checkProgSize compiles p (when it parses and is not huge) and fails when the estimate is
// below the real instruction count. It reports whether p was checked.
func checkProgSize(t *testing.T, p string) bool {
	t.Helper()
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return false
	}
	est := progSize(re)
	if est > 1<<16 {
		return false
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatalf("%q: compile: %v", p, err)
	}
	if est < len(prog.Inst) {
		t.Fatalf("%q: estimate %d < %d instructions", p, est, len(prog.Inst))
	}
	return true
}

// randPattern builds a random RE2 pattern from atoms, repeats, captures and alternations.
func randPattern(rng *rand.Rand, depth int) string {
	atoms := []string{`a`, `ab`, `\.`, `[a-z]`, `[^/]`, `.`, `\b`, `^`, `$`, `(?:)`, ``, `\d`, `/`}
	if depth == 0 || rng.IntN(3) == 0 {
		return atoms[rng.IntN(len(atoms))]
	}
	sub := func() string { return randPattern(rng, depth-1) }
	switch rng.IntN(9) {
	case 0:
		return sub() + sub() + sub()
	case 1:
		return sub() + `|` + sub() + `|` + sub()
	case 2:
		return `(` + sub() + `)`
	case 3:
		return `(?:` + sub() + `)*`
	case 4:
		return `(?:` + sub() + `)+?`
	case 5:
		return `(?:` + sub() + `)?`
	case 6:
		return fmt.Sprintf(`(?:%s){%d}`, sub(), rng.IntN(6))
	case 7:
		return fmt.Sprintf(`(?:%s){%d,}`, sub(), rng.IntN(6))
	default:
		n := rng.IntN(6)
		return fmt.Sprintf(`(?:%s){%d,%d}`, sub(), n, n+rng.IntN(6))
	}
}

// fill repeats unit after ^/srv/ up to 1024 bytes. Many-way alternations under {1000} give the
// largest program per byte that Go's parser still accepts (about 800,000 instructions).
func fill(unit string) string {
	p := `^/srv/`
	for len(p)+len(unit) <= 1024 {
		p += unit
	}
	return p
}

// TestStripIdiomPortableFirst: a candidate that portable refuses is never parsed, so \pL tables
// are not expanded for a hostile pattern, and the idiom is left in place (fix round 2).
func TestStripIdiomPortableFirst(t *testing.T) {
	hostile := `x(?!.*\.\.)` + strings.Repeat(`\pL`, 1100)
	for _, p := range []string{`^/srv/(?!.*\.\.)\pL+$`, `^/srv/(?!.*\.\.)\pL{1,2000}$`, hostile} {
		if rest, stripped, head, repeat := stripIdiom(p); rest != p || stripped || head || repeat {
			t.Errorf("stripIdiom(%.40q) = %.40q, %v, %v, %v; want it unchanged", p, rest, stripped, head, repeat)
		}
		if v := creditPattern(p, nil); v != vUnanalysable {
			t.Errorf("creditPattern(%.40q) = %v", p, v)
		}
	}
}
