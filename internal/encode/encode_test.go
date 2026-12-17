package encode

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestText(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"esc", "\x1b[31m", `\u001b[31m`},
		{"bidi", "a\u202eb", `a\u202eb`},
		{"tag", "\U000e0041", `\U000e0041`},
		{"invalid", "\xff", `\ufffd`},
		{"github", "##[error]x", `##\u005berror]x`},
		{"leading", "::warning::x", `\u003a:warning::x`},
		{"inner", "a::b", `a::b`},
		{"newline", "line\n::x", `line\u000a::x`},
		{"empty", "", ``},
		{"space1", " ::x", ` \u003a:x`},
		{"space2", "  ::x", `  \u003a:x`},
		{"ideographic", "\u3000::x", `\u3000::x`},
		{"spacea", " a", ` a`},
		{"space", " ", ` `},
		{"nbspColons", "\u00a0::x", `\u00a0::x`},
		{"lsepColons", "\u2028::x", `\u2028::x`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Text(c.in); got != c.want {
				t.Errorf("Text(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestJSON(t *testing.T) {
	got, err := JSON("##[x")
	if err != nil {
		t.Fatal(err)
	}
	if want := `"##\u005bx"`; string(got) != want {
		t.Errorf("JSON = %s, want %s", got, want)
	}
	seeds := []string{"##[error]x", "::stop-commands::t", "\x1b[31m", "\u202e", "\U000e0041", "\xff\xfe", "%0A", "\r\n::warning::", "a\n##[b"}
	v := map[string]string{}
	for _, s := range seeds {
		v[s] = s
	}
	out, err := JSON(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "##[") || strings.Contains(string(out), "\n") {
		t.Errorf("unsafe output %q", out)
	}
	std, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal(out, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(std, &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("round trip differs: %v vs %v", a, b)
	}
}

func TestJSONError(t *testing.T) {
	if _, err := JSON(make(chan int)); err == nil {
		t.Error("want error for unsupported type")
	}
}

func TestCommand(t *testing.T) {
	got := Command(Error, CommandProps{File: "a,b:c", Title: "x%\ny"}, "50%\r\nok")
	if want := `::error file=a%2Cb%3Ac,title=x%25\u000ay::50%25\u000d\u000aok`; got != want {
		t.Errorf("Command = %q, want %q", got, want)
	}
	if got := Command(Notice, CommandProps{}, "m"); got != "::notice::m" {
		t.Errorf("Command = %q", got)
	}
	if got := Command(Warning, CommandProps{Title: "t"}, "##[x"); got != `::warning title=t::##\u005bx` {
		t.Errorf("Command = %q", got)
	}
	defer func() {
		if recover() == nil {
			t.Error("want panic for unknown kind")
		}
	}()
	Command(CommandKind("set-env"), CommandProps{}, "x")
}

func TestSummaryBreakout(t *testing.T) {
	cases := []struct{ in, want string }{
		{"a`b", "``a`b``"},
		{"`", "`` ` ``"},
		{"", "`  `"},
		{"a``", "``` a`` ```"},
	}
	for _, c := range cases {
		if got := Summary(c.in); got != c.want {
			t.Errorf("Summary(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := Summary("see https://x"); !strings.Contains(got, "https[:]//x") {
		t.Errorf("Summary = %q", got)
	}
	got := Summary("``\n```\n![x](https://e.x)\n::stop-commands::")
	if strings.ContainsAny(got, "\r\n") || strings.Contains(got, "://") {
		t.Errorf("breakout: %q", got)
	}
}

func TestStopCommands(t *testing.T) {
	begin, end := StopCommands()
	if !regexp.MustCompile(`^::stop-commands::[A-Z2-7]{26,}$`).MatchString(begin) {
		t.Fatalf("begin = %q", begin)
	}
	tok := strings.TrimPrefix(begin, "::stop-commands::")
	if end != "::"+tok+"::" {
		t.Errorf("end = %q", end)
	}
	if b2, _ := StopCommands(); b2 == begin {
		t.Error("tokens repeat")
	}
}

// JSON writes every rune Text escapes (but U+FFFD, which Marshal makes of invalid UTF-8) as
// \uXXXX, with a UTF-16 surrogate pair above U+FFFF, so no invisible rune reaches a reader of
// the JSON or SARIF raw (cli#72).
func TestJSONEscapesInvisible(t *testing.T) {
	var runes []rune
	for r := rune(1); r <= unicode.MaxRune; r++ {
		if invisible(r) != invisible(r-1) {
			runes = append(runes, r-1, r)
		}
	}
	runes = append(runes, 0x202e, 0xe0041, 0xa0, 0x200b, 0xfeff)
	checked := 0
	for _, r := range runes {
		if !invisible(r) || r == utf8.RuneError || !utf8.ValidRune(r) {
			continue
		}
		in := "a" + string(r) + "b"
		out, err := JSON(map[string]string{"k": in})
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(string(out), r) {
			t.Errorf("JSON(%U) holds the raw rune: %q", r, out)
		}
		var back map[string]string
		if err := json.Unmarshal(out, &back); err != nil || back["k"] != in {
			t.Errorf("JSON(%U) = %q decodes to %q (%v)", r, out, back["k"], err)
		}
		checked++
	}
	if checked < 50 {
		t.Fatalf("only %d runes checked", checked)
	}
	for r, want := range map[rune]string{
		0x202e:  `\u202e`,
		0xe0041: `\udb40\udc41`,
		0xa0:    `\u00a0`,
	} {
		out, err := JSON("a" + string(r))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), want) {
			t.Errorf("JSON(%U) = %s, want it to hold %s", r, out, want)
		}
	}
}

// The hidden channels cli#56 reports are escaped too: the whole tag block (its unassigned code
// points are Cn, not Cf), every variation selector, and DEL (cli#72 A2). The list is written out
// here, not taken from invisible.
func TestInvisibleHiddenChannels(t *testing.T) {
	for _, r := range []rune{0x7f, 0xe0000, 0xe0001, 0xe0002, 0xe0010, 0xe001f, 0xe0041, 0xe007f, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef, 0x180b, 0x180f} {
		in := "a" + string(r) + "b"
		if out := Text(in); strings.ContainsRune(out, r) {
			t.Errorf("Text(%U) = %q holds the rune", r, out)
		}
		out, err := JSON(in)
		if err != nil {
			t.Fatal(err)
		}
		var back string
		if strings.ContainsRune(string(out), r) || json.Unmarshal(out, &back) != nil || back != in {
			t.Errorf("JSON(%U) = %s", r, out)
		}
	}
	for _, r := range []rune{'a', 0xe0080, 0xfe10, 0x2764} { // a plain letter, past the tag block, past the selectors, a heart
		if invisible(r) {
			t.Errorf("invisible(%U) = true", r)
		}
	}
}
