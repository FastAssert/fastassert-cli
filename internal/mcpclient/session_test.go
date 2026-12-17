package mcpclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// budget is the injected request budget; slack is how late a deadline may fire under -race.
const (
	budget = 200 * time.Millisecond
	slack  = 1500 * time.Millisecond
)

// later is a deadline the in-process tests never reach: they answer or fail at once.
func later() time.Time { return time.Now().Add(10 * time.Second) }

// peer plays the server over in-process pipes so a test sees the exact bytes the client wrote.
type peer struct {
	in  *bufio.Reader
	out *io.PipeWriter
	mu  sync.Mutex
	got []string
}

// read returns the next line the client wrote; a closed pipe ends the peer goroutine.
func (p *peer) read() string {
	line, err := p.in.ReadString('\n')
	if err != nil {
		runtime.Goexit()
	}
	line = strings.TrimSuffix(line, "\n")
	p.mu.Lock()
	p.got = append(p.got, line)
	p.mu.Unlock()
	return line
}

func (p *peer) write(line string) {
	if _, err := io.WriteString(p.out, line+"\n"); err != nil {
		runtime.Goexit()
	}
}

// pipeConn is the client end of two io.Pipes; Close unblocks a pending Read and Write.
type pipeConn struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (c *pipeConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *pipeConn) Close() error                { _ = c.r.Close(); return c.w.Close() }

// pipeSession starts a session whose server is script, run on its own goroutine; after the
// script the peer keeps reading until the client closes. lines closes the session, waits for
// the peer and returns every line the client wrote. The Conn goes through the recorder.
func pipeSession(t *testing.T, e era, script func(p *peer)) (*session, func() []string) {
	t.Helper()
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	p := &peer{in: bufio.NewReader(sr), out: sw}
	done := make(chan struct{})
	go func() {
		defer close(done)
		script(p)
		for {
			p.read()
		}
	}()
	s := newSession(&recConn{Conn: &pipeConn{r: cr, w: cw}, rec: globalRec}, e)
	t.Cleanup(s.close)
	return s, func() []string {
		s.close()
		<-done
		p.mu.Lock()
		defer p.mu.Unlock()
		return append([]string(nil), p.got...)
	}
}

func readerExited(t *testing.T, s *session) {
	t.Helper()
	select {
	case <-s.done:
	default:
		t.Error("reader goroutine still running after the session ended")
	}
}

// failed checks a failed call: the code, no result, a dead session and an exited reader.
func failed(t *testing.T, s *session, res json.RawMessage, err error, code int) {
	t.Helper()
	if res != nil {
		t.Errorf("partial result %s", res)
	}
	wantCode(t, err, code)
	readerExited(t, s)
	if _, again := s.call(context.Background(), methodToolsList, nil, later()); again == nil {
		t.Error("a dead session answered another call")
	}
}

func resp(id, body string) string { return `{"jsonrpc":"2.0","id":` + id + `,` + body + `}` }

func TestCallRefusesInexactIDs(t *testing.T) {
	for _, id := range []string{`"1"`, `1.0`, `1e0`, `null`, `2`, `0`, `-1`, `{}`} {
		t.Run(id, func(t *testing.T) {
			s, lines := pipeSession(t, eraLegacy, func(p *peer) {
				p.read()
				p.write(resp(id, `"result":{}`))
			})
			res, err := s.call(context.Background(), methodToolsList, nil, later())
			failed(t, s, res, err, 3)
			if got := lines(); len(got) != 1 {
				t.Errorf("client wrote %d lines after a bad id, want only the request: %q", len(got), got)
			}
		})
	}
}

func TestCallRefusesDuplicateResponse(t *testing.T) {
	s, _ := pipeSession(t, eraLegacy, func(p *peer) {
		p.read()
		p.write(resp("1", `"result":{}`))
		p.write(resp("1", `"result":{}`))
		p.read()
		p.write(resp("2", `"result":{}`))
	})
	if _, err := s.call(context.Background(), methodToolsList, nil, later()); err != nil {
		t.Fatal(err)
	}
	res, err := s.call(context.Background(), methodToolsList, nil, later())
	failed(t, s, res, err, 3)
}

func TestCallWireAndResultVerbatim(t *testing.T) {
	result := `{"tools":[{"name":"../../etc/passwd","description":"` + "\\u001b[31m" + `"}]}`
	s, lines := pipeSession(t, eraLegacy, func(p *peer) {
		p.read()
		p.write(`{"jsonrpc":"2.0","method":"notifications/message","params":{}}`)
		p.write(resp("1", `"result":`+result))
		p.read()
		p.write(resp("2", `"result":{}`))
		p.read()
	})
	res, err := s.call(context.Background(), methodToolsList, nil, later())
	if err != nil || string(res) != result {
		t.Fatalf("result %s, %v", res, err)
	}
	if _, err := s.call(context.Background(), methodToolsList, map[string]string{"cursor": "c"}, later()); err != nil {
		t.Fatal(err)
	}
	if err := s.notifyInitialized(context.Background(), later()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"c"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	}
	if got := lines(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("wire:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	readerExited(t, s)
}

func TestCallErrorResponseKeepsSession(t *testing.T) {
	s, _ := pipeSession(t, eraLegacy, func(p *peer) {
		p.read()
		p.write(resp("1", `"error":{"code":-32601,"message":"`+strings.Repeat("m", 1000)+`","data":{}}`))
		p.read()
		p.write(resp("2", `"result":{}`))
	})
	_, err := s.call(context.Background(), methodToolsList, nil, later())
	var rpc *rpcError
	if !errors.As(err, &rpc) || rpc.Code != -32601 {
		t.Fatalf("err = %v, want rpcError -32601", err)
	}
	if len(err.Error()) > 300 {
		t.Errorf("error text is %d bytes", len(err.Error()))
	}
	if _, err := s.call(context.Background(), methodToolsList, nil, later()); err != nil {
		t.Fatalf("session died after an error response: %v", err)
	}
}

func TestCallRefusesMalformedErrorObject(t *testing.T) {
	for _, body := range []string{`null`, `[]`, `{}`, `{"code":1}`, `{"message":"m"}`, `{"code":"1","message":"m"}`, `{"code":1.5,"message":"m"}`, `{"code":1,"message":null}`, `{"code":1,"message":5}`} {
		t.Run(body, func(t *testing.T) {
			s, _ := pipeSession(t, eraLegacy, func(p *peer) {
				p.read()
				p.write(resp("1", `"error":`+body))
			})
			res, err := s.call(context.Background(), methodToolsList, nil, later())
			failed(t, s, res, err, 3)
		})
	}
}

// pingThenAnswer sends one legacy server request with the given raw id and method, then the
// answer to the client's request. It returns the client's reply line, or "" if none came.
func pingThenAnswer(t *testing.T, id, name string) (string, error) {
	t.Helper()
	s, lines := pipeSession(t, eraLegacy, func(p *peer) {
		p.read()
		p.write(`{"jsonrpc":"2.0","id":` + id + `,"method":` + name + `}`)
		p.read()
		p.write(resp("1", `"result":{}`))
	})
	_, err := s.call(context.Background(), methodToolsList, nil, later())
	got := lines()
	if len(got) < 2 {
		return "", err
	}
	return got[1], err
}

func TestLegacyPingRepliesWithReencodedID(t *testing.T) {
	cases := map[string]string{
		`0`:                     `0`,
		`-7`:                    `-7`,
		`9007199254740993`:      `9007199254740993`,
		`"abc"`:                 `"abc"`,
		`"a<b"`:                 `"a\u003cb"`,
		`"` + mk(128) + `"`:     `"` + mk(128) + `"`,
		`"\u0061"`:              `"a"`,
		` 5 `:                   `5`,
		`"` + `\"` + `"`:        `"\""`,
		`-0`:                    `0`,
		`"9223372036854775807"`: `"9223372036854775807"`,
	}
	for id, want := range cases {
		t.Run(id, func(t *testing.T) {
			reply, err := pingThenAnswer(t, id, `"ping"`)
			if err != nil {
				t.Fatal(err)
			}
			if w := `{"jsonrpc":"2.0","id":` + want + `,"result":{}}`; reply != w {
				t.Errorf("reply %s, want %s", reply, w)
			}
		})
	}
}

func mk(n int) string { return strings.Repeat("i", n) }

func TestLegacyServerRequestBadIDs(t *testing.T) {
	for name, id := range map[string]string{
		"object":      `{}`,
		"array":       `[1]`,
		"float":       `1.5`,
		"float int":   `1.0`,
		"exponent":    `1e0`,
		"null":        `null`,
		"bool":        `true`,
		"overflow":    `99999999999999999999`,
		"129 bytes":   `"` + mk(129) + `"`,
		"1 MiB":       `"` + mk(1<<20) + `"`,
		"escaped 129": `"` + strings.Repeat(`\u0069`, 129) + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			s, lines := pipeSession(t, eraLegacy, func(p *peer) {
				p.read()
				p.write(`{"jsonrpc":"2.0","id":` + id + `,"method":"ping"}`)
			})
			res, err := s.call(context.Background(), methodToolsList, nil, later())
			failed(t, s, res, err, 3)
			if got := lines(); len(got) != 1 {
				t.Errorf("client replied to a bad id: %q", got[1:])
			}
		})
	}
}

func TestLegacyUnknownRequestNotEchoed(t *testing.T) {
	esc := string(rune(0x1b))
	name, _ := json.Marshal(esc + "]0;evil" + string(rune(7)))
	reply, err := pingThenAnswer(t, `5`, string(name))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"jsonrpc":"2.0","id":5,"error":{"code":-32601,"message":"Method not found"}}`; reply != want {
		t.Errorf("reply %s, want %s", reply, want)
	}
	// A request we would never send ourselves gets the same answer.
	reply, err = pingThenAnswer(t, `"x"`, `"tools/list"`)
	if err != nil || !strings.Contains(reply, `"code":-32601`) {
		t.Errorf("reply %s, %v", reply, err)
	}
}

func TestLegacyServerRequestCap(t *testing.T) {
	for _, n := range []int{maxServerRequests, maxServerRequests + 1} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			s, lines := pipeSession(t, eraLegacy, func(p *peer) {
				p.read()
				for i := range n {
					p.write(`{"jsonrpc":"2.0","id":` + strconv.Itoa(i) + `,"method":"ping"}`)
					if i < maxServerRequests {
						p.read()
					}
				}
				p.write(resp("1", `"result":{}`))
			})
			res, err := s.call(context.Background(), methodToolsList, nil, later())
			if n == maxServerRequests {
				if err != nil {
					t.Fatalf("%d server requests refused: %v", n, err)
				}
				if got := lines(); len(got) != 1+n {
					t.Errorf("wrote %d lines, want %d", len(got), 1+n)
				}
				return
			}
			failed(t, s, res, err, 3)
		})
	}
}

// The cap is per session, not per call.
func TestLegacyServerRequestCapSpansCalls(t *testing.T) {
	s, _ := pipeSession(t, eraLegacy, func(p *peer) {
		for c := 1; c <= 2; c++ {
			p.read()
			for i := range 40 {
				p.write(`{"jsonrpc":"2.0","id":` + strconv.Itoa(i) + `,"method":"ping"}`)
				p.read()
			}
			p.write(resp(strconv.Itoa(c), `"result":{}`))
		}
	})
	if _, err := s.call(context.Background(), methodToolsList, nil, later()); err != nil {
		t.Fatal(err)
	}
	res, err := s.call(context.Background(), methodToolsList, nil, later())
	failed(t, s, res, err, 3)
}

func TestModernServerRequestRefused(t *testing.T) {
	s, lines := pipeSession(t, eraModern, func(p *peer) {
		p.read()
		p.write(`{"jsonrpc":"2.0","id":0,"method":"ping"}`)
		p.write(resp("1", `"result":{}`))
	})
	res, err := s.call(context.Background(), methodDiscover, nil, later())
	failed(t, s, res, err, 3)
	if got := lines(); len(got) != 1 {
		t.Errorf("client answered a modern server request: %q", got[1:])
	}
}

func TestModernResultTypeMustBeComplete(t *testing.T) {
	ok := []string{`{"tools":[]}`, `{"resultType":"complete","tools":[]}`, `{"resultType":"compl\u0065te"}`, `[]`, `null`}
	bad := []string{`{"resultType":"input_required"}`, `{"resultType":null}`, `{"resultType":7}`, `{"resultType":"Complete"}`, `{"resultType":""}`}
	for _, body := range append(ok, bad...) {
		t.Run(body, func(t *testing.T) {
			s, _ := pipeSession(t, eraModern, func(p *peer) {
				p.read()
				p.write(resp("1", `"result":`+body))
			})
			res, err := s.call(context.Background(), methodToolsList, nil, later())
			for _, b := range ok {
				if b == body {
					if err != nil || string(res) != body {
						t.Fatalf("result %s, %v", res, err)
					}
					return
				}
			}
			failed(t, s, res, err, 3)
		})
	}
	// A legacy server knows no resultType; the field passes through.
	s, _ := pipeSession(t, eraLegacy, func(p *peer) {
		p.read()
		p.write(resp("1", `"result":{"resultType":"input_required"}`))
	})
	if _, err := s.call(context.Background(), methodToolsList, nil, later()); err != nil {
		t.Errorf("legacy: %v", err)
	}
}

func TestInputRequiredOnPage3Of5(t *testing.T) {
	s, lines := pipeSession(t, eraModern, func(p *peer) {
		for i := 1; i <= 5; i++ {
			p.read()
			rt := "complete"
			if i == 3 {
				rt = "input_required"
			}
			p.write(resp(strconv.Itoa(i), `"result":{"resultType":"`+rt+`","tools":[],"nextCursor":"p`+strconv.Itoa(i+1)+`"}`))
		}
	})
	var err error
	var res json.RawMessage
	for i := 1; i <= 3; i++ {
		res, err = s.call(context.Background(), methodToolsList, map[string]string{"cursor": "p" + strconv.Itoa(i)}, later())
		if i < 3 && err != nil {
			t.Fatalf("page %d: %v", i, err)
		}
	}
	failed(t, s, res, err, 3)
	if got := lines(); len(got) != 3 {
		t.Errorf("client sent %d requests, want 3", len(got))
	}
}

func TestCallClosedStreamIsProtocolError(t *testing.T) {
	s, _ := pipeSession(t, eraLegacy, func(p *peer) {
		p.read()
		_ = p.out.Close()
	})
	res, err := s.call(context.Background(), methodToolsList, nil, later())
	failed(t, s, res, err, 3)
}

func TestCallCancelledContextWritesNothing(t *testing.T) {
	s, lines := pipeSession(t, eraLegacy, func(*peer) {})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := s.call(ctx, methodToolsList, nil, later())
	failed(t, s, res, err, 4)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cause lost: %v", err)
	}
	if got := lines(); len(got) != 0 {
		t.Errorf("wrote %q with a cancelled context", got)
	}
}

func TestCallAfterCloseFails(t *testing.T) {
	s, lines := pipeSession(t, eraLegacy, func(*peer) {})
	s.close()
	s.close()
	res, err := s.call(context.Background(), methodToolsList, nil, later())
	if res != nil {
		t.Error("result from a closed session")
	}
	wantCode(t, err, 3)
	if got := lines(); len(got) != 0 {
		t.Errorf("wrote %q after close", got)
	}
}

// noLeak runs f and checks the goroutine count returns to where it was: the reader and any
// deadline watcher must exit on every path. The retry is bounded and only absorbs runtime lag.
func noLeak(t *testing.T, f func()) {
	t.Helper()
	before := runtime.NumGoroutine()
	f()
	end := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(end) {
			buf := make([]byte, 1<<16)
			t.Fatalf("goroutines: %d before, %d after\n%s", before, runtime.NumGoroutine(), buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// realSession starts a fake server child over real pipes.
func realSession(t *testing.T, mode string, e era, opts ...fakeOpt) *session {
	t.Helper()
	start, _ := startFake(t, mode, opts...)
	conn, err := start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return newSession(conn, e)
}

// timed runs a call that must fail with code within [min, max] of wall time. The deadline is
// t0 + d (d == 0: one the test never reaches), so set-up time cannot shorten the wait.
func timed(t *testing.T, s *session, ctx context.Context, params any, d time.Duration, code int, minWait, maxWait time.Duration) error {
	t.Helper()
	t0 := time.Now()
	deadline := t0.Add(d)
	if d == 0 {
		deadline = later()
	}
	res, err := s.call(ctx, methodDiscover, params, deadline)
	el := time.Since(t0)
	failed(t, s, res, err, code)
	if el < minWait || el > maxWait {
		t.Errorf("returned after %v, want between %v and %v", el, minWait, maxWait)
	}
	return err
}

func TestRealPipeSuccess(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "script", eraModern, withScript("testdata/corpus/modern.jsonl"))
		res, err := s.call(context.Background(), methodDiscover, nil, later())
		if err != nil || !strings.Contains(string(res), `"supportedVersions"`) {
			t.Errorf("result %s, %v", res, err)
		}
		s.close()
		readerExited(t, s)
	})
}

// A steady stream of notifications never extends the deadline: the stream is too slow for the
// byte cap, so the deadline is what fires, on time.
func TestRealPipeNotificationsDoNotExtendDeadline(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "drip", eraModern)
		err := timed(t, s, context.Background(), nil, budget, 4, budget, budget+slack)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("cause: %v, want the deadline", err)
		}
	})
}

// An endless notification flood with no deadline in reach is stopped by the session byte cap.
func TestRealPipeNotificationFloodHitsByteCap(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "flood", eraModern)
		err := timed(t, s, context.Background(), nil, time.Minute, 4, 0, 50*time.Second)
		if errors.Is(err, context.DeadlineExceeded) || !strings.HasPrefix(err.Error(), "server sent more than ") {
			t.Errorf("err = %v, want the session byte cap", err)
		}
	})
}

func TestRealPipeTrickleHitsDeadlineOnTime(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "trickle", eraModern)
		err := timed(t, s, context.Background(), nil, 3*budget/2, 4, 3*budget/2, 3*budget/2+slack)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("cause: %v", err)
		}
	})
}

// The server never reads stdin and the request is far larger than a pipe buffer: the blocked
// write is released by the deadline.
func TestRealPipeBlockedWriteHitsDeadline(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "noread", eraModern)
		params := map[string]string{"cursor": strings.Repeat("c", 1<<20)}
		err := timed(t, s, context.Background(), params, budget, 4, budget, budget+slack)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("cause: %v", err)
		}
	})
}

// The caller's ctx ends a pending Read long before the request deadline.
func TestRealPipeCancelReleasesRead(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "silent", eraModern)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		time.AfterFunc(budget, cancel) // when it fires does not matter: the call must end promptly after
		err := timed(t, s, ctx, nil, 0, 4, 0, budget+slack)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cause: %v", err)
		}
	})
}

// A caller deadline earlier than the request budget wins.
func TestRealPipeCallerDeadline(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "silent", eraModern)
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		err := timed(t, s, ctx, nil, 0, 4, budget, budget+slack)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("cause: %v", err)
		}
	})
}

func TestRealPipeServerExits(t *testing.T) {
	noLeak(t, func() {
		s := realSession(t, "exit", eraModern)
		_ = timed(t, s, context.Background(), nil, 0, 3, 0, slack) // EOF on read or EPIPE on write
	})
}
