// Package mcpclient is the stdio MCP client that reads an untrusted server's tool lists. It
// speaks only list methods, bounds every byte, time and page count, and treats the server's
// output as hostile; it never prints and never cleans what the server sent.
// Spec: "MCP client, subprocess probe and containment" and ADR-9.
package mcpclient

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// MaxMessage is the longest line (JSON-RPC message) accepted from a server, newline excluded.
const MaxMessage = 16 << 20

// maxSession caps every byte read over a session: pages, notifications, errors and blank lines.
const maxSession = surface.MaxRunBytes + MaxMessage

// maxServerString is how many bytes of a server-supplied string an error message may carry.
const maxServerString = 256

// Error is a failure of the client. Code is the CLI exit code: 3 for a protocol or shape
// problem, 4 for a cap or budget.
type Error struct {
	Code  int
	Msg   string
	cause error // for errors.Is (closed pipe, context); its text never reaches Msg
}

// Error returns the message, which never holds more than 256 bytes of server text.
func (e *Error) Error() string { return e.Msg }

// Unwrap returns the cause, so a caller can tell a deadline or cancel from a closed stream.
func (e *Error) Unwrap() error { return e.cause }

func protoErr(format string, a ...any) *Error { return &Error{Code: 3, Msg: fmt.Sprintf(format, a...)} }
func capErr(format string, a ...any) *Error   { return &Error{Code: 4, Msg: fmt.Sprintf(format, a...)} }

// withCause attaches cause to e for errors.Is without showing it.
func withCause(e *Error, cause error) *Error { e.cause = cause; return e }

// cut shortens a server string to 256 bytes at a rune boundary, and drops a token the cut
// shortened: the caller's redaction sees whole tokens only (cli#19).
func cut(s string) string {
	if len(s) > maxServerString {
		n := maxServerString
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = secrets.DropCutToken(s[:n])
	}
	return s
}

// cutQuote cuts a server string and quotes it, so control bytes in a message cannot reach the
// terminal or a log as themselves.
func cutQuote(s string) string { return fmt.Sprintf("%q", cut(s)) }

// message is one decoded JSON-RPC message. Fields are raw so the caller decides what to trust;
// Result bytes are exactly what the server sent.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

// frameReader reads newline-delimited messages and enforces the line and session caps.
type frameReader struct {
	br    *bufio.Reader
	total int64 // bytes consumed from br, blank lines included
}

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{br: bufio.NewReaderSize(r, 64<<10)}
}

// read returns the next message, skipping blank lines. Every failure is an *Error.
func (f *frameReader) read() (*message, error) {
	for {
		line, err := f.line()
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			continue
		}
		return decode(line)
	}
}

// line returns one line without its terminator (one trailing CR is tolerated). The caps are
// checked before a chunk is buffered, so a hostile server cannot make us hold more than
// MaxMessage plus one buffer of it.
func (f *frameReader) line() ([]byte, error) {
	var buf []byte
	for {
		chunk, err := f.br.ReadSlice('\n')
		if f.total += int64(len(chunk)); f.total > maxSession {
			return nil, capErr("server sent more than %d bytes", int64(maxSession))
		}
		// One extra byte is allowed here for a CR; the exact check follows once it is stripped.
		if len(buf)+len(chunk) > MaxMessage+2 {
			return nil, capErr("server sent a message longer than %d bytes", MaxMessage)
		}
		switch {
		case err == nil:
			buf = append(buf, chunk[:len(chunk)-1]...)
			if n := len(buf); n > 0 && buf[n-1] == '\r' {
				buf = buf[:n-1]
			}
			if len(buf) > MaxMessage {
				return nil, capErr("server sent a message longer than %d bytes", MaxMessage)
			}
			return buf, nil
		case errors.Is(err, bufio.ErrBufferFull):
			buf = append(buf, chunk...)
		case errors.Is(err, io.EOF) && len(buf)+len(chunk) == 0:
			return nil, withCause(protoErr("server closed the stream"), err)
		case errors.Is(err, io.EOF):
			return nil, withCause(protoErr("server closed the stream in the middle of a message"), err)
		default:
			return nil, withCause(protoErr("reading from the server failed"), err)
		}
	}
}

// logHint ends the errors a server that logs to stdout causes, as plain text or as JSON (cli#21).
const logHint = "(logs belong on stderr, not stdout)"

var envelopeKeys = map[string]bool{"jsonrpc": true, "id": true, "method": true, "params": true, "result": true, "error": true}

// decode parses one line strictly: canon's parser (duplicate keys, invalid UTF-8, depth, value
// count), then an exact-case key check, because encoding/json would match "Result" to "result".
func decode(line []byte) (*message, error) {
	v, err := canon.ParseLimit(line, surface.MaxValues)
	if err != nil {
		if errors.Is(err, canon.ErrTooManyValues) {
			return nil, capErr("server message has too many JSON values")
		}
		// The line is not echoed: a cut could split a token past the caller's redaction.
		return nil, protoErr("server sent invalid JSON: %v %s", err, logHint)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, protoErr("server message is not a JSON object (batches are not accepted) %s", logHint)
	}
	for _, k := range slices.Sorted(maps.Keys(obj)) { // sorted, so the error is the same every time
		if !envelopeKeys[k] {
			return nil, protoErr("server message has an unexpected key %s %s", cutQuote(k), logHint)
		}
	}
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		return nil, protoErr("server message has a field of the wrong type")
	}
	if m.JSONRPC != "2.0" {
		return nil, protoErr("server message is not JSON-RPC 2.0")
	}
	_, hasMethod := obj["method"]
	_, hasResult := obj["result"]
	_, hasError := obj["error"]
	_, hasID := obj["id"]
	switch {
	case hasMethod && (hasResult || hasError):
		return nil, protoErr("server message is both a request and a response")
	case hasMethod:
		if m.Method == "" {
			return nil, protoErr("server request has an empty method")
		}
	case hasResult == hasError:
		return nil, protoErr("server response needs exactly one of result and error")
	case !hasID:
		return nil, protoErr("server response has no id")
	}
	return &m, nil
}
