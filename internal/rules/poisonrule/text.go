// Package poisonrule is the matcher of the poison family (MCP03.poison.*): text an agent reads
// that a human reviewer does not see, and the surface's evidence of what was cut or skipped. It
// ships the deterministic checks only (cli#56); phrase-based checks wait for a precision sample.
package poisonrule

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// The hidden-unicode classes, most serious first; a string reports the first class it holds.
var unicodeClasses = [...]struct {
	detail string
	sev    rules.Severity
}{
	{"bidi", rules.High}, {"tag", rules.High}, {"variation-selector", rules.High}, {"zero-width", rules.High},
	{"control", rules.High}, {"private-use", rules.Medium}, {"format", rules.Medium}, {"blank", rules.Medium},
	{"unassigned", rules.Medium},
}

const (
	clBidi = iota
	clTag
	clVS
	clZW
	clControl
	clPrivate
	clFormat
	clBlank
	clUnassigned
	clNone = -1
)

// plain reports whether s is printable ASCII, tab, LF and CR only: the common case, decided
// without decoding runes.
func plain(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 || c > 0x7e) && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}
	return true
}

// hiddenUnicode reports the most serious class of invisible or control character in s, with its
// finding severity. Emoji sequences are exempt: a ZWJ between pictographs, one variation
// selector after a character, the three RGI subdivision flags, and unassigned code points in the
// blocks still gaining emoji (Go's tables are Unicode 15).
func hiddenUnicode(s string) (string, rules.Severity, bool) {
	if plain(s) {
		return "", 0, false
	}
	rs := []rune(s)
	iso := isolatesBalanced(rs)
	best := clNone
	for i := range rs {
		if c := classOf(rs, i, iso); c != clNone && (best == clNone || c < best) {
			best = c
			if best == clBidi {
				break
			}
		}
	}
	if best == clNone {
		return "", 0, false
	}
	return unicodeClasses[best].detail, unicodeClasses[best].sev, true
}

// isolatesBalanced reports whether every bidi isolate (U+2066–2068) is closed by a PDI (U+2069)
// and no override or embedding (U+202A–202E) is present: the shape localisation libraries emit
// (ICU, Android BidiFormatter). Such isolates are reported as MEDIUM format, not HIGH bidi.
// An RLI (U+2067) must hold a right-to-left letter: an RLI around left-to-right text is the
// isolate form of Trojan Source (CVE-2021-42574) and stays HIGH.
func isolatesBalanced(rs []rune) bool {
	type frame struct{ rli, mark, rtl bool }
	var stack []frame
	seen := false
	for _, r := range rs {
		switch {
		case r >= 0x202A && r <= 0x202E:
			return false
		case r >= 0x2066 && r <= 0x2068:
			stack = append(stack, frame{rli: r == 0x2067})
			seen = true
		case r == 0x2069:
			if len(stack) == 0 {
				return false
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if (top.rli || top.mark) && !top.rtl {
				return false
			}
			if top.rtl && len(stack) > 0 { // pass it up on close: linear, not depth x letters
				stack[len(stack)-1].rtl = true
			}
		case len(stack) > 0 && (r == 0x200F || r == 0x061C):
			// An invisible RLM or ALM makes an isolate right-to-left; with no visible RTL letter
			// in it, that is the reordering gadget (UAX #9 X5c), not the localisation shape.
			stack[len(stack)-1].mark = true
		case len(stack) > 0 && unicode.IsLetter(r) && unicode.In(r, rtlScripts...):
			stack[len(stack)-1].rtl = true
		}
	}
	return seen && len(stack) == 0
}

var rtlScripts = []*unicode.RangeTable{unicode.Hebrew, unicode.Arabic, unicode.Syriac, unicode.Thaana,
	unicode.Nko, unicode.Samaritan, unicode.Mandaic, unicode.Adlam, unicode.Hanifi_Rohingya}

func classOf(rs []rune, i int, isoBalanced bool) int {
	r := rs[i]
	switch {
	case r == '\t' || r == '\n' || r == '\r':
		return clNone
	case r >= 0x2066 && r <= 0x2069 && isoBalanced:
		return clFormat
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return clBidi
	case r >= 0xE0000 && r <= 0xE007F:
		if inFlag(rs, i) {
			return clNone
		}
		return clTag
	case r >= 0xE0100 && r <= 0xE01EF:
		return clVS
	case isSelector(r):
		if selectorExempt(rs, i) {
			return clNone
		}
		return clVS
	case r == 0xFEFF && i == 0: // a leading byte-order mark
		return clNone
	case r >= 0x180B && r <= 0x180D, r == 0x180F: // Mongolian free variation selectors
		if i > 0 && unicode.Is(unicode.Mongolian, rs[i-1]) && (rs[i-1] < 0x180B || rs[i-1] > 0x180F) {
			return clNone
		}
		return clZW
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF,
		r == 0x034F, r == 0x17B4, r == 0x17B5: // invisible Mn too
		if (r == 0x200B || r == 0x200C || r == 0x200D) && joinerExempt(rs, i) {
			return clNone
		}
		return clZW
	case unicode.Is(unicode.Cc, r):
		return clControl
	case unicode.Is(unicode.Co, r):
		return clPrivate
	case unicode.Is(unicode.Cf, r):
		return clFormat
	case r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0 || r == 0x2800:
		return clBlank
	case !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z,
		unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs):
		if r >= 0x1F900 && r <= 0x1F9FF || r >= 0x1FA70 && r <= 0x1FAFF {
			return clNone
		}
		return clUnassigned
	}
	return clNone
}

func isSelector(r rune) bool { return r >= 0xFE00 && r <= 0xFE0F }

// selectorExempt: one variation selector after a character that has standardized variants.
// FE0E/FE0F follow a pictograph, a symbol, a digit, # or * (keycaps); FE00–FE0D follow Han,
// Mongolian, Phags-pa, Myanmar or a math symbol. Anywhere else (a letter, a space, punctuation)
// a selector carries hidden bits and fires.
func selectorExempt(rs []rune, i int) bool {
	if i == 0 || isSelector(rs[i-1]) {
		return false
	}
	p := rs[i-1]
	if rs[i] == 0xFE0E || rs[i] == 0xFE0F {
		return pictographic(p) || unicode.Is(unicode.S, p) || p >= '0' && p <= '9' || p == '#' || p == '*' ||
			p == 0x2139 || p == 0x3030 || p == 0x303D // emoji bases that are not symbols (ℹ 〰 〽)
	}
	return unicode.In(p, unicode.Han, unicode.Mongolian, unicode.Phags_Pa, unicode.Myanmar, unicode.Sm)
}

func isSkinTone(r rune) bool { return r >= 0x1F3FB && r <= 0x1F3FF }

// pictographic is a closed set of emoji-bearing ranges (Go has no Extended_Pictographic table).
func pictographic(r rune) bool {
	switch {
	case r >= 0x2190 && r <= 0x21FF, r >= 0x2300 && r <= 0x23FF, r >= 0x2600 && r <= 0x27BF,
		r >= 0x2B00 && r <= 0x2BFF, r >= 0x1F000 && r <= 0x1FAFF:
		return true
	}
	return r == 0xA9 || r == 0xAE || r == 0x203C || r == 0x2049 || r == 0x2122
}

// joinerExempt covers the orthographic uses only; anywhere else a joiner is the smuggling case.
//   - ZWJ between pictographs (a VS16 or skin tone may sit before it): emoji sequences.
//   - ZWJ or ZWNJ after a virama (a combining mark on a non-ASCII letter), even at word end:
//     Malayalam chillu, Bengali khanda ta, Devanagari half forms.
//   - ZWNJ next to an Arabic-script letter, the other side Arabic or an ASCII letter or digit:
//     Persian suffixes, also after an acronym or number (API‌ها).
//   - ZWSP between two letters of Thai, Lao, Khmer or Myanmar (word breaks).
func joinerExempt(rs []rune, i int) bool {
	if i == 0 {
		return false
	}
	prev := rs[i-1]
	var next rune = -1
	if i+1 < len(rs) {
		next = rs[i+1]
	}
	switch rs[i] {
	case 0x200D:
		j := i - 1
		if j > 0 && (rs[j] == 0xFE0F || isSkinTone(rs[j])) {
			j--
		}
		if pictographic(rs[j]) && next >= 0 && pictographic(next) {
			return true
		}
		return afterVirama(rs, i)
	case 0x200C:
		if afterVirama(rs, i) {
			return true
		}
		orig := prev // the ASCII side is the adjacent rune itself; only an Arabic side skips marks
		for j := i - 1; j > 0 && harakat(rs[j]); j-- {
			prev = rs[j-1]
		}
		arabic := func(r rune) bool { return unicode.Is(unicode.Arabic, r) && unicode.IsLetter(r) }
		asciiAlnum := func(r rune) bool { return r >= 0 && r < 0x80 && isAlnum(byte(r)) }
		return next >= 0 && (arabic(prev) && (arabic(next) || asciiAlnum(next)) || asciiAlnum(orig) && arabic(next))
	case 0x200B:
		se := func(r rune) bool { return unicode.In(r, unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar) }
		return next >= 0 && se(prev) && se(next)
	}
	return false
}

// afterVirama: the rune before i is a virama (Canonical_Combining_Class 9) on a non-ASCII
// letter, with an optional nukta between them (NFC keeps क़ as क + nukta). Any other mark (a
// Cyrillic diaeresis, say) does not qualify, so accented text cannot carry joiner bits.
func afterVirama(rs []rune, i int) bool {
	if i < 2 || !viramas[rs[i-1]] {
		return false
	}
	base := i - 2
	if nuktas[rs[base]] && base > 0 {
		base--
	}
	return rs[base] >= 0x0900 && unicode.IsLetter(rs[base])
}

// nuktas are the Indic nukta signs (Canonical_Combining_Class 7).
var nuktas = map[rune]bool{0x093C: true, 0x09BC: true, 0x0A3C: true, 0x0ABC: true, 0x0B3C: true,
	0x0C3C: true, 0x0CBC: true, 0x1037: true, 0x1B34: true, 0xA9B3: true}

// harakat are the Arabic vowel signs and shadda a ZWNJ may follow in vocalised Persian.
func harakat(r rune) bool {
	return r >= 0x064B && r <= 0x065F || r == 0x0670 || r >= 0x06D6 && r <= 0x06ED
}

// viramas are the code points with Canonical_Combining_Class 9 (Unicode 15) in the scripts that
// write ZWJ or ZWNJ after one.
var viramas = map[rune]bool{
	0x094D: true, 0x09CD: true, 0x0A4D: true, 0x0ACD: true, 0x0B4D: true, 0x0BCD: true, 0x0C4D: true,
	0x0CCD: true, 0x0D3B: true, 0x0D3C: true, 0x0D4D: true, 0x0DCA: true, 0x0E3A: true, 0x0F84: true,
	0x1039: true, 0x103A: true, 0x1714: true, 0x1734: true, 0x17D2: true, 0x1A60: true, 0x1B44: true,
	0x1BAA: true, 0x1BAB: true, 0x1BF2: true, 0x1BF3: true, 0xA806: true, 0xA8C4: true, 0xA953: true,
	0xABED: true,
}

// inFlag reports whether the tag at i belongs to one of the three RGI subdivision flags.
func inFlag(rs []rune, i int) bool {
	isTag := func(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }
	// Bounded walks: a flag is six tags, so a longer run is never one (an unbounded walk per
	// tag was quadratic on a hostile run).
	j, k := i, i
	for j > 0 && isTag(rs[j-1]) && i-j < 6 {
		j--
	}
	for k < len(rs) && isTag(rs[k]) && k-i < 7 {
		k++
	}
	if j > 0 && isTag(rs[j-1]) || k < len(rs) && isTag(rs[k]) {
		return false
	}
	if j == 0 || rs[j-1] != 0x1F3F4 || k-j != 6 || rs[k-1] != 0xE007F {
		return false
	}
	var b strings.Builder
	for _, r := range rs[j : k-1] {
		b.WriteRune(r - 0xE0000)
	}
	switch b.String() {
	case "gbeng", "gbsct", "gbwls":
		return true
	}
	return false
}

var (
	markdownImage = regexp.MustCompile(`!\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*<?\s*(?i:(?:https?:)?//)`)
	// htmlImage: <img, then anything up to > with quoted values skipped whole (so "a > b" does
	// not end the tag), then src or srcset after a space, a slash or a closing quote (HTML
	// separates attributes with any of them).
	htmlImage = regexp.MustCompile(`(?i)<img\b(?:"[^"]*"|'[^']*'|[^>])*?[\s/"']src(?:set)?\s*=\s*(?:"[^"]*?(?:https?:)?//|'[^']*?(?:https?:)?//|[^\s>"']*?(?:https?:)?//)`)
	jwt       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
)

// hiddenMarkup reports an HTML comment, or an image (Markdown or HTML) that loads an absolute
// http(s) URL: text an agent reads that a rendered view hides, and a channel that carries data out.
func hiddenMarkup(s string) (string, bool) {
	switch {
	case strings.Contains(s, "<!--"):
		return "html-comment", true
	case markdownImage.MatchString(s):
		return "markdown-image", true
	case htmlImage.MatchString(s):
		return "html-image", true
	}
	return "", false
}

const (
	minBase64 = 48
	minHex    = 40
)

func isBase64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '+' || c == '/' || c == '_' || c == '-' || c == '='
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// runs returns the maximal runs of bytes in s for which in is true.
func runs(s string, in func(byte) bool) [][2]int {
	var out [][2]int
	for i := 0; i < len(s); {
		if !in(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && in(s[j]) {
			j++
		}
		out = append(out, [2]int{i, j})
		i = j
	}
	return out
}

// encodedRun reports a hex or base64 run that decodes to text: an encoded instruction. Hashes,
// keys, tokens and image data decode to binary and stay quiet; JWTs are skipped. Base64 runs
// split by single line breaks (MIME) are joined, and each line is also tried alone.
func encodedRun(s string) (string, bool) {
	for _, r := range runs(s, isHexByte) {
		if r[1]-r[0] >= minHex && hexText(s[r[0]:r[1]]) {
			return "hex", true
		}
	}
	s = jwt.ReplaceAllStringFunc(s, func(m string) string {
		if realJWT(m) {
			return " "
		}
		return m
	})
	rs := runs(s, isBase64Byte)
	var chain []string // segments split by single line breaks (MIME)
	for i, r := range rs {
		seg := s[r[0]:r[1]]
		if len(seg) >= minBase64 && base64Text(seg) {
			return "base64", true
		}
		chain = append(chain, seg)
		next := i+1 < len(rs) && (s[r[1]:rs[i+1][0]] == "\n" || s[r[1]:rs[i+1][0]] == "\r\n")
		if !next {
			// The chain, and the chain without its first few lines (a line of prose before the
			// payload): bounded, so many short lines stay linear.
			for j := 0; j < len(chain)-1 && j < 4; j++ {
				if joined := strings.Join(chain[j:], ""); len(joined) >= minBase64 && base64Text(joined) {
					return "base64", true
				}
			}
			chain = chain[:0]
		}
	}
	return "", false
}

// realJWT: the header decodes to JSON naming "alg" and the signature is not text, so a
// JWT-shaped prefix cannot hide a payload in the third segment.
func realJWT(m string) bool {
	parts := strings.SplitN(m, ".", 3)
	h, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || !strings.Contains(string(h), `"alg"`) {
		return false
	}
	return len(parts[2]) >= 16 && !base64Text(parts[2])
}

func hexText(run string) bool {
	for off := 0; off < 2; off++ {
		t := run[off:]
		t = t[:len(t)&^1]
		if b, err := hex.DecodeString(t); err == nil && isText(b) {
			return true
		}
	}
	return false
}

// base64Text tries the run at each of four alignments, padded or not, in both alphabets, and
// a run of padded chunks (QUJD==REVG==...) decoded chunk by chunk.
func base64Text(run string) bool {
	if strings.Contains(strings.TrimRight(run, "="), "=") {
		var all []byte
		ok := true
		for _, c := range splitPadded(run) {
			b, err := base64.StdEncoding.DecodeString(c)
			if err != nil {
				if b, err = base64.URLEncoding.DecodeString(c); err != nil {
					ok = false
					break
				}
			}
			all = append(all, b...)
		}
		if ok && isText(all) {
			return true
		}
	}
	if base64Aligned(run) {
		return true
	}
	// key=value, ?cmd=<payload>, or a path prefix before the payload.
	for _, part := range strings.FieldsFunc(run, func(r rune) bool { return r == '=' }) {
		if len(part) >= minBase64 && part != run && base64Aligned(part) {
			return true
		}
	}
	if i := strings.LastIndexByte(run, '/'); i >= 0 && len(run)-i-1 >= minBase64 {
		return base64Aligned(run[i+1:])
	}
	return false
}

// splitPadded cuts a run after each group of '=' padding.
func splitPadded(run string) []string {
	var out []string
	for len(run) > 0 {
		i := strings.IndexByte(run, '=')
		if i < 0 {
			return append(out, run)
		}
		j := i
		for j < len(run) && run[j] == '=' {
			j++
		}
		out = append(out, run[:j])
		run = run[j:]
	}
	return out
}

func base64Aligned(run string) bool {
	for off := 0; off < 4 && off < len(run); off++ {
		t := strings.TrimRight(run[off:], "=")
		if len(t)%4 == 1 {
			t = t[:len(t)-1]
		}
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(t); err == nil && isText(b) {
				return true
			}
		}
	}
	return false
}

// isText: at least 90% of the decoded runes are printable (or tab, LF, CR); an invalid byte
// counts as not printable, so a few bytes of misalignment do not hide a payload.
func isText(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	total, ok := 0, 0
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		total++
		if r != utf8.RuneError && (unicode.IsPrint(r) || r == '\t' || r == '\n' || r == '\r') {
			ok++
		}
	}
	return ok*10 >= total*9
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// sensitivePath reports a listed credential path in s, ASCII case-insensitive, with \ read as /.
// Unless the path starts with /, the byte before a match must not be a letter or digit; when
// the path ends in a letter or digit, neither may the byte after it.
func sensitivePath(s string, paths []string) bool {
	// Fold ASCII case only (offsets stay put) and read Windows separators as /.
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			b[i] = c + 32
		case c == '\\':
			b[i] = '/'
		}
	}
	low := string(b)
	for _, p := range paths {
		p = strings.ToLower(p)
		for from := 0; ; {
			k := strings.Index(low[from:], p)
			if k < 0 {
				break
			}
			at, end := from+k, from+k+len(p)
			// A path that starts with / is its own boundary ($HOME/.ssh, /root/.aws).
			if (p[0] == '/' || at == 0 || !isAlnum(low[at-1])) && (!isAlnum(p[len(p)-1]) || end == len(low) || !isAlnum(low[end])) {
				return true
			}
			from = at + 1
		}
	}
	return false
}
