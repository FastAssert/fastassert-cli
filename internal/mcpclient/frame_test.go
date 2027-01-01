package mcpclient

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// repeatReader yields b forever and counts the bytes handed out.
type repeatReader struct {
	b []byte
	n int64
}

func (r *repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b[(r.n+int64(i))%int64(len(r.b))]
	}
	r.n += int64(len(p))
	return len(p), nil
}

func readOne(t *testing.T, in string) (*message, error) {
	t.Helper()
	return newFrameReader(strings.NewReader(in)).read()
}

func wantCode(t *testing.T, err error, code int) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("err = %v, want *Error with code %d", err, code)
	}
}

// Hostile input first: every case is a protocol error (exit 3) with no message.
func TestReadMessageRejectsHostile(t *testing.T) {
	cases := map[string]string{
		"duplicate key":        `{"jsonrpc":"2.0","id":1,"id":2,"result":{}}`,
		"mixed-case Result":    `{"jsonrpc":"2.0","id":1,"Result":{}}`,
		"mixed-case JSONRPC":   `{"JSONRPC":"2.0","id":1,"result":{}}`,
		"mixed-case ID":        `{"jsonrpc":"2.0","ID":1,"result":{}}`,
		"unknown key":          `{"jsonrpc":"2.0","id":1,"result":{},"extra":1}`,
		"invalid UTF-8":        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"\xff\"}",
		"lone surrogate":       `{"jsonrpc":"2.0","id":1,"result":"\ud800"}`,
		"batch array":          `[{"jsonrpc":"2.0","id":1,"result":{}}]`,
		"scalar":               `42`,
		"null":                 `null`,
		"bad version":          `{"jsonrpc":"1.0","id":1,"result":{}}`,
		"no version":           `{"id":1,"result":{}}`,
		"numeric version":      `{"jsonrpc":2.0,"id":1,"result":{}}`,
		"result and error":     `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}}`,
		"neither":              `{"jsonrpc":"2.0","id":1}`,
		"method with result":   `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`,
		"empty method":         `{"jsonrpc":"2.0","method":""}`,
		"method not a string":  `{"jsonrpc":"2.0","method":5}`,
		"response without id":  `{"jsonrpc":"2.0","result":{}}`,
		"trailing data":        `{"jsonrpc":"2.0","id":1,"result":{}} {}`,
		"truncated":            `{"jsonrpc":"2.0","id":1,"resul`,
		"too deep":             `{"jsonrpc":"2.0","id":1,"result":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`,
		"NUL byte":             "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"\x00\"}",
		"whitespace-only line": " ",
		"null method":          `{"jsonrpc":"2.0","id":1,"method":null}`,
		"null jsonrpc":         `{"jsonrpc":null,"id":1,"result":{}}`,
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			m, err := readOne(t, line+"\n")
			if m != nil {
				t.Fatalf("got a message %+v", m)
			}
			wantCode(t, err, 3)
		})
	}
}

func TestReadMessageTooManyValuesIsCap(t *testing.T) {
	line := `{"jsonrpc":"2.0","id":1,"result":[` + strings.Repeat("0,", surface.MaxValues) + `0]}`
	_, err := readOne(t, line+"\n")
	wantCode(t, err, 4)
}

func TestReadMessageLineCap(t *testing.T) {
	// A line with no newline stops at the cap, without reading the stream to the end.
	src := &repeatReader{b: []byte("x")}
	_, err := newFrameReader(src).read()
	wantCode(t, err, 4)
	if src.n > MaxMessage+1<<17 {
		t.Fatalf("read %d bytes before refusing; cap is %d", src.n, MaxMessage)
	}
}

func padded(n int) string {
	const head, tail = `{"jsonrpc":"2.0","id":1,"result":"`, `"}`
	return head + strings.Repeat("a", n-len(head)-len(tail)) + tail
}

func TestReadMessageLineCapExact(t *testing.T) {
	m, err := readOne(t, padded(MaxMessage)+"\n")
	if err != nil || m == nil {
		t.Fatalf("a line of exactly MaxMessage bytes: %v", err)
	}
	_, err = readOne(t, padded(MaxMessage+1)+"\n")
	wantCode(t, err, 4)
	// A CR before the newline is not content, but a line one byte over still is refused.
	_, err = readOne(t, padded(MaxMessage+1)+"\r\n")
	wantCode(t, err, 4)
}

func TestReadMessageSessionCapBlankLines(t *testing.T) {
	src := &repeatReader{b: []byte("\n")}
	_, err := newFrameReader(src).read()
	wantCode(t, err, 4)
	if limit := int64(surface.MaxRunBytes+MaxMessage) + 1<<17; src.n > limit {
		t.Fatalf("read %d bytes of blank lines; cap is about %d", src.n, limit)
	}
}

func TestReadMessageSessionCapCountsMessages(t *testing.T) {
	line := `{"jsonrpc":"2.0","method":"notifications/x"}` + "\n"
	r := newFrameReader(&repeatReader{b: []byte(line)})
	var n int64
	for {
		m, err := r.read()
		if err != nil {
			wantCode(t, err, 4)
			break
		}
		if m.Method != "notifications/x" {
			t.Fatalf("method %q", m.Method)
		}
		n += int64(len(line))
	}
	if n > surface.MaxRunBytes+MaxMessage {
		t.Fatalf("accepted %d bytes; cap is %d", n, surface.MaxRunBytes+MaxMessage)
	}
	if n < surface.MaxRunBytes+MaxMessage-int64(len(line)) {
		t.Fatalf("refused early at %d bytes", n)
	}
}

func TestReadMessageStreamClosed(t *testing.T) {
	_, err := readOne(t, "")
	wantCode(t, err, 3)
	_, err = readOne(t, "\n\n")
	wantCode(t, err, 3)
	// A complete JSON value without its newline is a truncated line, not a message.
	_, err = readOne(t, `{"jsonrpc":"2.0","method":"m"}`)
	wantCode(t, err, 3)
}

// A server that logs to stdout breaks the protocol: the error says where logs belong, and does
// not echo the line, whose cut could split a token past redaction (cli#21).
func TestReadMessageLogLine(t *testing.T) {
	const hint = "(logs belong on stderr, not stdout)"
	for _, line := range []string{"2027/01/01 12:00:00 listening", "[INFO] started", "Server running", `{"jsonrpc":"2.0",}`, `{"level":"info","msg":"started"}`, `["started"]`, "2027"} {
		_, err := readOne(t, line+"\n")
		wantCode(t, err, 3)
		if !strings.Contains(err.Error(), hint) {
			t.Errorf("%q: error %q lacks the hint", line, err)
		}
		if strings.Contains(err.Error(), "listening") || strings.Contains(err.Error(), "started") || strings.Contains(err.Error(), "running") {
			t.Errorf("%q: the line is echoed: %q", line, err)
		}
	}
	for range 20 { // of several unexpected keys, always the first in order
		if _, err := readOne(t, `{"msg":"x","time":1,"level":"info","pid":2}`+"\n"); !strings.Contains(err.Error(), `key "level" `) {
			t.Fatalf("error %q does not name the first key", err)
		}
	}
	_, err := readOne(t, `{"jsonrpc":"2.0","id":1,"result":[`+strings.Repeat("0,", surface.MaxValues)+"0]}\n")
	wantCode(t, err, 4)
	if strings.Contains(err.Error(), hint) {
		t.Errorf("the value cap carries the log hint: %q", err)
	}
}

func TestReadMessageCRLFAndBlankLines(t *testing.T) {
	r := newFrameReader(strings.NewReader("\n\r\n" + `{"jsonrpc":"2.0","id":7,"result":{"a":1}}` + "\r\n\n" + `{"jsonrpc":"2.0","method":"m","params":{}}` + "\n"))
	m, err := r.read()
	if err != nil {
		t.Fatal(err)
	}
	if m.JSONRPC != "2.0" || string(m.ID) != "7" || string(m.Result) != `{"a":1}` || m.Method != "" || m.Error != nil {
		t.Fatalf("response: %+v", m)
	}
	m, err = r.read()
	if err != nil || m.Method != "m" || string(m.Params) != "{}" || m.ID != nil {
		t.Fatalf("notification: %+v, %v", m, err)
	}
	// A lone CR inside the line is not a terminator.
	_, err = readOne(t, `{"jsonrpc":"2.0",`+"\r"+`"method":"m"}`+"\n")
	if err != nil {
		t.Fatalf("CR is JSON whitespace: %v", err)
	}
}

func TestReadMessageKeepsBytesVerbatim(t *testing.T) {
	// ANSI, zero-width, bidi and a null result survive untouched; the client never cleans.
	res := `{"name":"\u001b[31mred\u200b\u202e","d":"\u001b]0;x\u0007"}`
	in := `{"jsonrpc":"2.0","id":9,"result":` + res + `}`
	m, err := readOne(t, in+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if want := in[strings.Index(in, `"result":`)+9 : len(in)-1]; string(m.Result) != want {
		t.Fatalf("result = %q, want %q", m.Result, want)
	}
	m, err = readOne(t, `{"jsonrpc":"2.0","id":null,"result":null}`+"\n")
	if err != nil || string(m.Result) != "null" || string(m.ID) != "null" {
		t.Fatalf("null result: %+v, %v", m, err)
	}
	m, err = readOne(t, `{"jsonrpc":"2.0","id":"a","error":{"code":-32601,"message":"no"}}`+"\n")
	if err != nil || string(m.Error) != `{"code":-32601,"message":"no"}` || m.Result != nil || string(m.ID) != `"a"` {
		t.Fatalf("error response: %+v, %v", m, err)
	}
}

// The session must tell why a read failed (its own Close versus the server's) with errors.Is,
// but the cause's text never reaches Msg.
func TestReadMessageReaderErrorKeepsCause(t *testing.T) {
	_, err := newFrameReader(io.MultiReader(strings.NewReader("{"), errReader{})).read()
	wantCode(t, err, 3)
	if !errors.Is(err, errBoom) {
		t.Errorf("cause lost: %v", err)
	}
	if strings.Contains(err.Error(), "boom") {
		t.Errorf("cause text in the message: %q", err.Error())
	}
	for _, in := range []string{"", "{"} {
		_, err = readOne(t, in)
		if !errors.Is(err, io.EOF) {
			t.Errorf("closed stream after %q: cause not io.EOF: %v", in, err)
		}
	}
}

var errBoom = errors.New("boom")

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errBoom }

func TestCutQuote(t *testing.T) {
	long := strings.Repeat("\u00e9", 200) // 400 bytes
	got := cutQuote(long)
	if want := `"` + strings.Repeat("\u00e9", 128) + `"`; got != want {
		t.Fatalf("bad cut: %q", got)
	}
	if got := cutQuote("a\x1b[31m"); got != `"a\x1b[31m"` {
		t.Fatalf("control bytes must be escaped: %s", got)
	}
	if got := cutQuote(strings.Repeat("a", 256)); got != `"`+strings.Repeat("a", 256)+`"` {
		t.Fatal("256 bytes must pass unchanged")
	}
	if got := cutQuote(strings.Repeat("a", 257)); got != `"`+strings.Repeat("a", 256)+`"` {
		t.Fatal("257 bytes must be cut to 256")
	}
	// 255 ASCII + a 2-byte rune straddles the cut: the rune is dropped whole.
	if got := cutQuote(strings.Repeat("a", 255) + "\u00e9"); got != `"`+strings.Repeat("a", 255)+`"` {
		t.Fatalf("rune straddling the cut: %q", got)
	}
}

func TestErrorString(t *testing.T) {
	e := &Error{Code: 4, Msg: "too big"}
	if e.Error() != "too big" {
		t.Fatal(e.Error())
	}
}

// A token across the 256-byte cut is no whole token any more, so the redaction of the printed
// line cannot see it: cut drops its first part (cli#19). Text that was not cut is left alone.
func TestCutDropsCutToken(t *testing.T) {
	tok := "gh" + "p_" + strings.Repeat("a1B2", 9)
	pad := strings.Repeat("x", 239) + " "
	if got := cut(pad + tok); got != pad {
		t.Errorf("cut = %q", got)
	}
	if short := "x " + tok; cut(short) != short {
		t.Errorf("an uncut string changed: %q", cut(short))
	}
}
