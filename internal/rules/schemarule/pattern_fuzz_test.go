package schemarule

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

func FuzzPathPattern(f *testing.F) {
	for _, s := range []string{
		``, `.*`, `^/srv/data/.*`, `^/srv/data/[a-z]+$`, `^/srv/data/([a-z]+/)*[a-z]+$`,
		`^/srv/data/(?!.*\.\.)[a-z./]+$`, `^(?!.*\.\.)/srv/data/.*$`, `^/srv/data/[a-z]+(?:$|/)`,
		`^/srv/[^]+$`, `^/srv/(?=x)`, `^/srv/data/[`, `^https://api\.example\.com/`,
		`^/srv/(?!.*\.\.)a|.*`, `^C:\\pub\\[a-z]+$`, `^(api|www)\.example\.com$`,
		`^/srv/data/[a-z0-9_-]{1,255}$`, strings.Repeat("a", 1025),
		`^/a/\.\./(?!.*\.\.)[a-z]+$`, `^/srv/data/[a[:punct:]]+$`, `^/srv/(?:(?:[a-z]{10}){10}){10}$`,
		`^[a-z0-9_-]+$`, `^[\w-]+\.txt$`, `^[a-z.]+$`, `^/[a-z/]+$`, `^[a-z]+(/[a-z]+)*$`, `[a-z]+`, `^$`,
		`^\\\\\?\\.*$`, `^file:///[a-z/]+$`, `^~/[a-z/]+$`, `^\\\\\?\\C:\\srv\\[a-z\\]+$`, `^\\\\\?\\UNC\\srv1\\[a-z\\]+$`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		checkProgSize(t, p)
		if pathPattern(p, nil) == vBounded {
			checkNoDotDot(t, p)
			checkFileName(t, p)
		}
		for _, fn := range []func(string, *patternBudget) verdict{pathPattern, urlPattern} {
			got := fn(p, nil)
			switch got {
			case vBounded, vNoPrefix, vDotDot, vUnanalysable, vRepeat:
			default:
				t.Fatalf("%q: verdict %d", p, got)
			}
			if len(p) > 1024 && got != vUnanalysable {
				t.Fatalf("%d-byte pattern: %v", len(p), got)
			}
			// With the counter spent, nothing past the text checks is analysed.
			b := &patternBudget{left: 0}
			if v := fn(p, b); (v != vBudget && v != vUnanalysable && v != vRepeat) || b.left != 0 {
				t.Fatalf("%q: spent budget gave %v, left %d", p, v, b.left)
			}
		}
		// cli#83: the credit check on other strings never panics and gives one of its verdicts.
		switch v := creditPattern(p, nil); v {
		case vBounded, vUnanalysable, vRepeat:
		default:
			t.Fatalf("%q: credit verdict %v", p, v)
		}
		// The credit counter is charged before any parse.
		if v := creditPattern(p, &patternBudget{left: 0}); v != vBudget {
			t.Fatalf("%q: spent credit counter gave %v", p, v)
		}
	})
}

// checkNoDotDot is the standing soundness probe: a vBounded path pattern (no idiom stripped)
// must not match its own literal prefix followed by a "..".
func checkNoDotDot(t *testing.T, p string) {
	t.Helper()
	if _, stripped, _, _ := stripIdiom(p); stripped {
		return
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		t.Fatalf("%q: vBounded but does not parse: %v", p, err)
	}
	lit, _ := anchoredLiteral(re)
	rx := regexp.MustCompile(p)
	for _, s := range []string{"..", "../x", "a/../x", "/.."} {
		if rx.MatchString(string(lit) + s) {
			t.Fatalf("%q: vBounded but matches %q", p, string(lit)+s)
		}
	}
}

// checkFileName is the soundness probe for a pattern judged vBounded as a file name (no idiom,
// and pathWalk finds no separator): Go regexp must not match a string holding "/", "\" or "..".
func checkFileName(t *testing.T, p string) {
	t.Helper()
	rest, stripped, _, _ := stripIdiom(p)
	if stripped {
		return
	}
	_, prog, _ := analyse(rest, nil)
	if prog == nil {
		t.Fatalf("%q: vBounded but not analysed", p)
	}
	if sep, _ := pathWalk(prog); sep {
		return // bounded by a pinned directory, probed by checkNoDotDot
	}
	rx := regexp.MustCompile(p)
	for _, bad := range []string{"/", "\\", ".."} {
		for _, s := range []string{bad, "a" + bad, bad + "a", "a" + bad + "a", "0" + bad + "0", "_" + bad + "_", "." + bad + ".", "x.txt" + bad, bad + "x.txt", "A-" + bad + "-z"} {
			if rx.MatchString(s) {
				t.Fatalf("%q: a file-name pattern matches %q", p, s)
			}
		}
	}
}
