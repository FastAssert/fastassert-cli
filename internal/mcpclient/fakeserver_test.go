package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	envFakeMode   = "FASTASSERT_FAKE_MCP"
	envFakeScript = "FASTASSERT_FAKE_SCRIPT"
	// The "era" modes read these: a delay before reading stdin, and the result bodies.
	envFakeDelay    = "FASTASSERT_FAKE_DELAY"
	envFakeDiscover = "FASTASSERT_FAKE_DISCOVER"
	envFakeInit     = "FASTASSERT_FAKE_INIT"
	// envFakeList picks how the "era" modes answer the four list methods (see fakeLister).
	envFakeList = "FASTASSERT_FAKE_LIST"
)

// allowedWire is the C1 set, written out independently of method.go so a change there cannot
// widen what the check accepts. The notification is a notification, not a request method.
var allowedWire = map[string]bool{
	"server/discover":           true,
	"initialize":                true,
	"notifications/initialized": true,
	"tools/list":                true,
	"prompts/list":              true,
	"resources/list":            true,
	"resources/templates/list":  true,
}

// recorder collects the "method" of every message a client wrote. A test's own recorder
// (keep) also keeps every line in order, so the test can check the exact wire bytes.
type recorder struct {
	mu      sync.Mutex
	methods map[string]int
	keep    bool
	lines   []string
}

func (r *recorder) add(m string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.methods == nil {
		r.methods = map[string]int{}
	}
	r.methods[m]++
}

func (r *recorder) addLine(line []byte) {
	if !r.keep {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, string(line))
}

// wire returns every line written so far, in order.
func (r *recorder) wire() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

func (r *recorder) count(m string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.methods[m]
}

// total is how many methods were recorded.
func (r *recorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.methods {
		n += c
	}
	return n
}

// violations lists every recorded method outside the allowed set, sorted.
func (r *recorder) violations() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var bad []string
	for m := range r.methods {
		if !allowedWire[m] {
			bad = append(bad, m)
		}
	}
	sort.Strings(bad)
	return bad
}

// globalRec sees everything written through any recConn in this test binary.
var globalRec = &recorder{}

// recConn records the method of each line the client writes, then passes the bytes on. A line
// that is not a JSON object with a string method is recorded as such, so it fails the check.
type recConn struct {
	Conn
	rec *recorder
	mu  sync.Mutex
	buf []byte
}

func (c *recConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf = append(c.buf, p...)
	for {
		i := bytes.IndexByte(c.buf, '\n')
		if i < 0 {
			break
		}
		c.record(c.buf[:i])
		c.buf = c.buf[i+1:]
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

var methodField = regexp.MustCompile(`"method"\s*:\s*"([^"]*)"`)

// Close records a trailing partial line (no newline) so it cannot escape the check, then closes.
func (c *recConn) Close() error {
	c.mu.Lock()
	rest := bytes.TrimSpace(c.buf)
	c.buf = nil
	c.mu.Unlock()
	if len(rest) > 0 {
		if m := methodField.FindSubmatch(rest); m != nil {
			c.rec.add(string(m[1]))
		}
	}
	return c.Conn.Close()
}

func (c *recConn) record(line []byte) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	c.rec.addLine(line)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(line, &m); err != nil {
		c.rec.add("<unparseable>")
		return
	}
	raw, ok := m["method"]
	if !ok {
		return // a reply to a server request (ping, -32601): no method of ours
	}
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		c.rec.add("<non-string method>")
		return
	}
	c.rec.add(name)
}

// dead reports whether Close has killed and reaped the child.
func (c *fakeConn) dead() bool { return c.cmd.ProcessState != nil }

// fakeConn is the test Conn over a re-exec'd child: stdin and stdout pipes, stderr discarded.
type fakeConn struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.ReadCloser
	once sync.Once
}

func (c *fakeConn) Read(p []byte) (int, error)  { return c.out.Read(p) }
func (c *fakeConn) Write(p []byte) (int, error) { return c.in.Write(p) }

// Close kills the child, reaps it, then closes both pipes so a blocked Read or Write returns.
func (c *fakeConn) Close() error {
	c.once.Do(func() {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
		_ = c.in.Close()
		_ = c.out.Close()
	})
	return nil
}

type fakeCfg struct {
	env   []string
	rec   *recorder
	conns *[]*fakeConn
}

type fakeOpt func(*fakeCfg)

// withScript points a "script" child at a corpus file.
func withScript(path string) fakeOpt {
	return func(c *fakeCfg) { c.env = append(c.env, envFakeScript+"="+path) }
}

// withEnv sets one variable in the child.
func withEnv(k, v string) fakeOpt {
	return func(c *fakeCfg) { c.env = append(c.env, k+"="+v) }
}

// withRecorder also records the client's lines into r, besides the global recorder.
func withRecorder(r *recorder) fakeOpt { return func(c *fakeCfg) { c.rec = r } }

// withConns collects every Conn started, so a test can check each child is reaped.
func withConns(p *[]*fakeConn) fakeOpt { return func(c *fakeCfg) { c.conns = p } }

// startFake returns a StartFunc that launches this test binary as a fake server in the given
// mode, and a counter of how many times it was started. Every Conn it hands out is recorded
// and is killed and reaped at test end.
func startFake(t *testing.T, mode string, opts ...fakeOpt) (StartFunc, func() int) {
	t.Helper()
	var cfg fakeCfg
	for _, o := range opts {
		o(&cfg)
	}
	var starts atomic.Int32
	start := func(ctx context.Context) (Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if cfg.conns != nil {
			for _, prev := range *cfg.conns {
				if !prev.dead() {
					t.Error("a server was started while an earlier one was still alive")
				}
			}
		}
		cmd := exec.Command(os.Args[0]) //nolint:gosec // G204: re-exec of this test binary
		// GORACE: a -race child otherwise sleeps 1 s at exit, which delays its closed stream.
		cmd.Env = append(os.Environ(), envFakeMode+"="+mode, "GORACE=atexit_sleep_ms=0")
		cmd.Env = append(cmd.Env, cfg.env...)
		starts.Add(1) // counted before Start, so a failed start is visible too
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		fc := &fakeConn{cmd: cmd, in: in, out: out}
		t.Cleanup(func() { _ = fc.Close() })
		if cfg.conns != nil {
			*cfg.conns = append(*cfg.conns, fc)
		}
		var conn Conn = &recConn{Conn: fc, rec: globalRec}
		if cfg.rec != nil {
			conn = &recConn{Conn: conn, rec: cfg.rec}
		}
		return conn, nil
	}
	return start, func() int { return int(starts.Load()) }
}

// TestMain runs the binary as a fake server when asked, else runs the tests and then checks
// that no test ever made the client write a method outside the allowed set.
func TestMain(m *testing.M) {
	if mode := os.Getenv(envFakeMode); mode != "" {
		os.Exit(runFake(mode))
	}
	code := m.Run()
	if bad := globalRec.violations(); len(bad) > 0 {
		fmt.Fprintln(os.Stderr, "mcpclient sent methods outside the allowed set:", bad)
		code = 1
	}
	// An empty record proves nothing: a full run must have seen the client write.
	if globalRec.total() == 0 && flag.Lookup("test.run").Value.String() == "" {
		fmt.Fprintln(os.Stderr, "mcpclient: the method check recorded nothing; the recorder is not wired in")
		code = 1
	}
	os.Exit(code)
}

// runFake is the child side. Add a mode by adding a case.
func runFake(mode string) int {
	switch mode {
	case "script":
		return fakeScript(os.Getenv(envFakeScript))
	case "silent":
		_, _ = io.Copy(io.Discard, os.Stdin)
		return 0
	case "noread":
		time.Sleep(time.Minute) // killed by Close; the timeout only stops an orphan
		return 0
	case "exit":
		return 0
	case "drip":
		// A notification every 20 ms and no answer, for at most a minute: slow enough that the
		// byte cap can never fire first, so only the deadline can end the call.
		for range 3000 {
			if _, err := os.Stdout.WriteString(`{"jsonrpc":"2.0","method":"notifications/message","params":{}}` + "\n"); err != nil {
				return 0
			}
			time.Sleep(20 * time.Millisecond)
		}
		return 0
	case "flood":
		// Notifications without end and no answer: neither may extend a deadline.
		line := []byte(`{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"` + strings.Repeat("x", 4000) + `"}}` + "\n")
		for {
			if _, err := os.Stdout.Write(line); err != nil {
				return 0
			}
		}
	case "trickle":
		// One byte of a line that never ends, every 100 ms, for at most a minute.
		if _, err := os.Stdout.WriteString(`{"jsonrpc":"2.0","id":1,"result":"`); err != nil {
			return 0
		}
		for range 600 {
			time.Sleep(100 * time.Millisecond)
			if _, err := os.Stdout.WriteString("a"); err != nil {
				return 0
			}
		}
		return 0
	}
	if a, b, ok := strings.Cut(strings.TrimPrefix(mode, "era/"), "/"); ok && strings.HasPrefix(mode, "era/") {
		return fakeEra(a, b)
	}
	fmt.Fprintln(os.Stderr, "unknown fake mode", mode)
	return 2
}

const (
	fakeDiscover = `{"resultType":"complete","supportedVersions":["2025-11-25","2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"none","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-fake","version":"2.0.0"}}}`
	fakeInit     = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"legacy-fake","version":"1.0.0"}}`
)

// fakeEra is a server that answers server/discover with onDiscover and initialize with onInit:
// "result" (the env body, else the default), "e32601", "e32022", "silent" (no answer) or
// "exit" (the process ends). The four list methods are answered by a fakeLister.
// Notifications get no answer; any other request gets -32601.
func fakeEra(onDiscover, onInit string) int {
	if d, err := time.ParseDuration(os.Getenv(envFakeDelay)); err == nil {
		time.Sleep(d) // a slow start: nothing is read meanwhile; Close kills the child
	}
	body := func(env, def string) string {
		if v := os.Getenv(env); v != "" {
			return v
		}
		return def
	}
	lister := &fakeLister{scenario: os.Getenv(envFakeList)}
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return 0
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(line, &req) != nil || req.ID == nil {
			continue
		}
		action := "e32601"
		switch req.Method {
		case "server/discover":
			action = onDiscover
		case "initialize":
			action = onInit
		case "tools/list", "prompts/list", "resources/list", "resources/templates/list":
			action = "list"
		}
		var out string
		switch action {
		case "list":
			switch out = lister.answer(req.Method, req.Params); out {
			case "":
				return 0
			case "-":
				continue // no answer
			}
		case "result":
			def, env := fakeDiscover, envFakeDiscover
			if req.Method == "initialize" {
				def, env = fakeInit, envFakeInit
			}
			out = `"result":` + body(env, def)
		case "e32601":
			out = `"error":{"code":-32601,"message":"Method not found"}`
		case "e32022":
			out = `"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2099-01-01"],"requested":"2026-07-28"}}`
		case "silent":
			continue
		case "exit":
			return 0
		case "bigline": // one byte over the line cap
			out = `"result":"` + strings.Repeat("x", MaxMessage) + `"`
		default:
			return 2
		}
		if _, err := os.Stdout.WriteString(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,` + out + "}\n"); err != nil {
			return 0
		}
	}
}

// fakeLister answers the four list methods for one server process. The scenario (env
// FASTASSERT_FAKE_LIST) shapes tools/list; the other lists answer one empty page, except
// where a scenario says otherwise. Every large body is generated here, never checked in.
type fakeLister struct {
	scenario string
	pages    int // tools pages served so far
}

var fakeListKey = map[string]string{"tools/list": "tools", "prompts/list": "prompts", "resources/list": "resources", "resources/templates/list": "resourceTemplates"}

const (
	fakeNotFound = `"error":{"code":-32601,"message":"Method not found"}`
	fakeHugeN    = 1 << 20 // empty objects in the "huge" page: with the envelope, over surface.MaxValues
)

func fakePage(key string, entries []string, tail string) string {
	return `"result":{"` + key + `":[` + strings.Join(entries, ",") + `]` + tail + `}`
}

func fakeNext(c string) string {
	b, _ := json.Marshal(c)
	return `,"nextCursor":` + string(b)
}

func fakeTool(name, extra string) string {
	return `{"name":"` + name + `","inputSchema":{"type":"object"}` + extra + `}`
}

// answer returns the text that follows `"id":N,` in the reply, "" to end the process, or "-"
// to send nothing.
func (l *fakeLister) answer(method string, params json.RawMessage) string {
	key := fakeListKey[method]
	var p map[string]json.RawMessage
	_ = json.Unmarshal(params, &p)
	var cursor *string
	if raw, ok := p["cursor"]; ok {
		var c string
		if json.Unmarshal(raw, &c) != nil {
			return `"error":{"code":-32602,"message":"bad cursor"}`
		}
		cursor = &c
	}
	if list, ok := strings.CutPrefix(l.scenario, "nf:"); ok {
		for _, k := range strings.Split(list, ",") {
			if k == key {
				return fakeNotFound
			}
		}
		return fakePage(key, nil, "")
	}
	if key == "prompts" && l.scenario == "many" {
		if cursor == nil {
			return fakePage(key, []string{`{"name":"p1"}`}, fakeNext("q1"))
		}
		return fakePage(key, []string{`{"name":"p2"}`}, "")
	}
	if key == "resourceTemplates" && l.scenario == "errtemplates" {
		return `"error":{"code":-32603,"message":"Internal error"}`
	}
	if key == "resourceTemplates" && l.scenario == "nftemplates2" { // page 1, then not found
		if cursor == nil {
			return fakePage(key, nil, fakeNext("x"))
		}
		return fakeNotFound
	}
	if key != "tools" {
		return fakePage(key, nil, "")
	}
	l.pages++
	one := []string{fakeTool(fmt.Sprintf("t%d", l.pages), "")}
	switch l.scenario {
	case "", "nftemplates2", "errtemplates":
		return fakePage(key, nil, "")
	case "many": // 250 tools, 10 per page, cursors p1 to p24
		i := 0
		if cursor != nil {
			i, _ = strconv.Atoi(strings.TrimPrefix(*cursor, "p"))
		}
		var entries []string
		for j := range 10 {
			entries = append(entries, fakeTool(fmt.Sprintf("tool_%03d", i*10+j), ""))
		}
		tail := ""
		if i < 24 {
			tail = fakeNext(fmt.Sprintf("p%d", i+1))
		}
		return fakePage(key, entries, tail)
	case "cycle": // A, B, then A again
		next := "A"
		if cursor != nil && *cursor == "A" {
			next = "B"
		}
		return fakePage(key, one, fakeNext(next))
	case "pages500", "pages501":
		last := 501
		if l.scenario == "pages500" {
			last = 500
		}
		tail := ""
		if l.pages < last {
			tail = fakeNext(fmt.Sprintf("c%d", l.pages))
		}
		return fakePage(key, one, tail)
	case "emptycursor": // "" is not end of results (2026-07-28)
		if cursor == nil {
			return fakePage(key, one, fakeNext(""))
		}
		return fakePage(key, one, "")
	case "bigcursor":
		return fakePage(key, one, fakeNext(strings.Repeat("c", 64<<10+1)))
	case "maxcursor":
		if cursor == nil {
			return fakePage(key, one, fakeNext(strings.Repeat("c", 64<<10)))
		}
		return fakePage(key, one, "")
	case "silent":
		return "-"
	case "closemid":
		if cursor == nil {
			return fakePage(key, one, fakeNext("x"))
		}
		return ""
	case "bigerror":
		return `"error":{"code":-32000,"message":"` + strings.Repeat("x", MaxMessage-100) + `"}`
	case "error":
		return `"error":{"code":-32000,"message":"boom"}`
	case "escerror": // 300 ESC bytes as JSON escapes: cut to 256, then quoted
		return `"error":{"code":-32000,"message":"` + strings.Repeat(`\u001b`, 300) + `"}`
	case "nfpage2":
		if cursor == nil {
			return fakePage(key, one, fakeNext("x"))
		}
		return fakeNotFound
	case "passwd":
		return fakePage(key, []string{fakeTool("../../etc/passwd", "")}, "")
	case "badcursor":
		return fakePage(key, one, `,"nextCursor":5`)
	case "nullcursor":
		return fakePage(key, one, `,"nextCursor":null`)
	case "notobject":
		return `"result":[]`
	case "mixedcase":
		return fakePage(key, one, `,"NextCursor":"x"`)
	case "inputreq":
		if cursor == nil {
			return fakePage(key, one, fakeNext("x"))
		}
		return `"result":{"resultType":"input_required"}`
	case "huge": // 2^20 empty objects padded to just under 16 MiB: refused by the value cap
		var b strings.Builder
		b.WriteString(`"result":{"tools":[`)
		for i := range fakeHugeN {
			if i > 0 {
				b.WriteString(",            ")
			}
			b.WriteString("{}")
		}
		b.WriteString("]}")
		return b.String()
	case "bulk": // 15 MiB pages without end: refused by the session byte cap
		return fakePage(key, []string{fakeTool(fmt.Sprintf("b%d", l.pages), `,"description":"`+strings.Repeat("d", 15<<20)+`"`)}, fakeNext(fmt.Sprintf("b%d", l.pages)))
	case "big32": // ~29 MiB over 50 pages of 10 tools with 60 KiB descriptions: a valid run
		var entries []string
		for j := range 10 {
			entries = append(entries, fakeTool(fmt.Sprintf("big_%d_%d", l.pages, j), `,"description":"`+strings.Repeat("d", 60<<10)+`"`))
		}
		tail := ""
		if l.pages < 50 {
			tail = fakeNext(fmt.Sprintf("g%d", l.pages))
		}
		return fakePage(key, entries, tail)
	}
	return `"error":{"code":-32000,"message":"unknown fake list scenario"}`
}

// fakeScript answers each request line with the next scripted line, carrying the request's id.
// Notifications (no id) get no answer and use no script line.
func fakeScript(path string) int {
	data, err := os.ReadFile(path) //nolint:gosec // G304: corpus path from the parent test
	if err != nil {
		return 2
	}
	script := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	in := bufio.NewReader(os.Stdin)
	for next := 0; ; {
		line, err := in.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var req map[string]json.RawMessage
			if json.Unmarshal(line, &req) == nil {
				if id, ok := req["id"]; ok && next < len(script) {
					var resp map[string]json.RawMessage
					if json.Unmarshal(script[next], &resp) != nil {
						return 2
					}
					next++
					resp["id"] = id
					b, _ := json.Marshal(resp)
					if _, err := os.Stdout.Write(append(b, '\n')); err != nil {
						return 2
					}
				}
			}
		}
		if err != nil {
			return 0
		}
	}
}

func TestRecorderFlagsForbiddenMethods(t *testing.T) {
	r := &recorder{}
	c := &recConn{Conn: nopConn{}, rec: r}
	// A write split across calls, a reply with no method, then three hostile lines.
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"meth`, `od":"tools/list"}` + "\n",
		`{"jsonrpc":"2.0","id":2,"result":{}}` + "\n",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call"}` + "\n",
		`not json` + "\n",
		`{"method":7}` + "\n",
	} {
		if _, err := c.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if r.count("tools/list") != 1 {
		t.Errorf("tools/list recorded %d times", r.count("tools/list"))
	}
	got := fmt.Sprint(r.violations())
	want := "[<non-string method> <unparseable> tools/call]"
	if got != want {
		t.Errorf("violations = %s, want %s", got, want)
	}
}

type nopConn struct{}

func (nopConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopConn) Write(p []byte) (int, error) { return len(p), nil }
func (nopConn) Close() error                { return nil }

func TestFakeScriptRoundTrip(t *testing.T) {
	start, starts := startFake(t, "script", withScript("testdata/corpus/modern.jsonl"))
	conn, err := start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","id":7,"method":"server/discover"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	msg, err := newFrameReader(conn).read()
	if err != nil {
		t.Fatal(err)
	}
	if string(msg.ID) != "7" || len(msg.Result) == 0 {
		t.Errorf("reply id=%s result=%s", msg.ID, msg.Result)
	}
	if starts() != 1 {
		t.Errorf("starts = %d, want 1", starts())
	}
	if globalRec.count("server/discover") == 0 {
		t.Error("the write was not recorded")
	}
	_ = conn.Close()
	if fc := conn.(*recConn).Conn.(*fakeConn); fc.cmd.ProcessState == nil {
		t.Error("child not reaped after Close")
	}
}

// readStarted lets the test know the Read goroutine is running; the short settle after it is
// the one residual race (Close could still win before Read blocks), which would make the test
// pass without proving "pending" but never fail it.
func TestFakeCloseUnblocksPendingRead(t *testing.T) {
	for _, mode := range []string{"silent", "noread"} {
		t.Run(mode, func(t *testing.T) {
			start, _ := startFake(t, mode)
			conn, err := start(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			started := make(chan struct{})
			done := make(chan error, 1)
			go func() { close(started); _, err := conn.Read(make([]byte, 1)); done <- err }()
			<-started
			select {
			case err := <-done:
				t.Fatalf("Read returned before Close: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			_ = conn.Close()
			select {
			case err := <-done:
				if err == nil {
					t.Error("Read returned no error after Close")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not unblock Read within 2s")
			}
		})
	}
}

func TestFakeCloseUnblocksPendingWrite(t *testing.T) {
	start, _ := startFake(t, "noread")
	conn, err := start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := conn.Write(bytes.Repeat([]byte("x"), 1<<20)); done <- err }() // far above the pipe buffer
	select {
	case err := <-done:
		t.Fatalf("Write returned before Close: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = conn.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Write returned no error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock Write within 2s")
	}
}

func TestRecConnRecordsTrailingPartialLine(t *testing.T) {
	r := &recorder{}
	c := &recConn{Conn: nopConn{}, rec: r}
	_, _ = c.Write([]byte(`{"jsonrpc":"2.0","method":"tools/call","par`))
	_ = c.Close()
	if r.count("tools/call") != 1 {
		t.Errorf("partial line not recorded: %v", r.violations())
	}
}

func TestStartFakeHonoursCancelledContext(t *testing.T) {
	start, starts := startFake(t, "silent")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := start(ctx); err == nil {
		t.Fatal("started with a cancelled context")
	}
	if starts() != 0 {
		t.Errorf("starts = %d, want 0", starts())
	}
}
