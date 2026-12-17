package rules

import "strings"

func isUpper(b byte) bool { return b >= 'A' && b <= 'Z' }
func isLower(b byte) bool { return b >= 'a' && b <= 'z' }

// Tokens splits a name on camelCase (keeping acronym runs: fileURL is file,url; URLPath is
// url,path; an upper-case run keeps a trailing lower-case s: URLs is urls) and on '_', '-', '.'
// and ASCII digits. It lower-cases ASCII only; bytes of 0x80 and above stay inside a token. Empty
// tokens are dropped. It is linear in the name.
func Tokens(name string) []string {
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end > start {
			out = append(out, strings.Map(func(r rune) rune {
				if r >= 'A' && r <= 'Z' {
					return r + 32
				}
				return r
			}, name[start:end]))
		}
		start = -1
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		switch {
		case b == '_' || b == '-' || b == '.' || (b >= '0' && b <= '9'):
			flush(i)
			continue
		case start < 0:
			start = i
			continue
		}
		if isUpper(b) && i > 0 {
			p := name[i-1]
			switch {
			case isLower(p) || p >= 0x80:
				flush(i)
				start = i
			case isUpper(p) && i+1 < len(name) && isLower(name[i+1]):
				// UR|LPath splits before the L; URL|s does not (a plural keeps its run).
				if name[i+1] != 's' || (i+2 < len(name) && isLower(name[i+2])) {
					flush(i)
					start = i
				}
			}
		}
	}
	flush(len(name))
	return out
}
