package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The exact lines the client writes during era detection (C4, C6).
const (
	wireMeta        = `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"mcp-client","version":"1.0.0"}}`
	wireDiscover    = `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":` + wireMeta + `}}`
	wireInitialize  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"mcp-client","version":"1.0.0"}}}`
	wireInitialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
)

var listMethods = []string{"tools/list", "prompts/list", "resources/list", "resources/templates/list"}

// listsModern is the four first-page list requests from id onwards, each with the modern _meta.
func listsModern(id int) []string {
	var out []string
	for i, m := range listMethods {
		out = append(out, `{"jsonrpc":"2.0","id":`+strconv.Itoa(id+i)+`,"method":"`+m+`","params":{"_meta":`+wireMeta+`}}`)
	}
	return out
}

// listsLegacy is the four first-page list requests from id onwards: no params at all.
func listsLegacy(id int) []string {
	var out []string
	for i, m := range listMethods {
		out = append(out, `{"jsonrpc":"2.0","id":`+strconv.Itoa(id+i)+`,"method":"`+m+`"}`)
	}
	return out
}

func cat(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var (
	// wireModern is a whole modern List: discover, then the four lists.
	wireModern = cat([]string{wireDiscover}, listsModern(2))
	// wireLegacy is a whole legacy List after the failed discover: handshake, then the lists.
	wireLegacy = cat([]string{wireInitialize, wireInitialized}, listsLegacy(2))
	// emptyPages is what the fake's default lists return: one empty page each.
	emptyPages = surface.Pages{
		Tools: []json.RawMessage{json.RawMessage(`{"tools":[]}`)}, Prompts: []json.RawMessage{json.RawMessage(`{"prompts":[]}`)},
		Resources: []json.RawMessage{json.RawMessage(`{"resources":[]}`)}, ResourceTemplates: []json.RawMessage{json.RawMessage(`{"resourceTemplates":[]}`)},
	}
)

var (
	serverModern = &surface.Server{Name: "modern-fake", Version: "2.0.0", ProtocolVersion: "2026-07-28"}
	serverLegacy = &surface.Server{Name: "legacy-fake", Version: "1.0.0", ProtocolVersion: "2025-11-25"}
	// roomy is for tests whose subject is not a budget: no deadline can fire in them.
	roomy = Options{StartupTimeout: 5 * time.Second, RequestTimeout: 5 * time.Second}
	// bulky is roomy for tests that move a near-16 MiB line: the "bigerror" one took 8 s under
	// -race on a hosted Linux runner.
	bulky = Options{StartupTimeout: time.Minute, RequestTimeout: time.Minute}
)

// fixture is one fake server and everything a test checks about it.
type fixture struct {
	t      *testing.T
	start  StartFunc
	starts func() int
	rec    *recorder
	conns  []*fakeConn
}

func newFixture(t *testing.T, mode string, opts ...fakeOpt) *fixture {
	t.Helper()
	f := &fixture{t: t, rec: &recorder{keep: true}}
	f.start, f.starts = startFake(t, mode, append(opts, withRecorder(f.rec), withConns(&f.conns))...)
	return f
}

// check asserts the number of starts, the exact lines written and that every child is reaped
// by the time List returned (C3: Close on every path, success included).
func (f *fixture) check(starts int, wire ...string) {
	f.t.Helper()
	f.reaped(starts)
	if got := f.rec.wire(); strings.Join(got, "\n") != strings.Join(wire, "\n") {
		f.t.Errorf("wire:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wire, "\n"))
	}
}

// reaped asserts the number of starts and that every child is dead by the time List returned.
func (f *fixture) reaped(starts int) {
	f.t.Helper()
	if got := f.starts(); got != starts {
		f.t.Errorf("starts = %d, want %d", got, starts)
	}
	for i, c := range f.conns {
		if !c.dead() {
			f.t.Errorf("server %d still alive after List returned", i+1)
		}
	}
}

// sent returns the lines the client wrote with method m, in order.
func (f *fixture) sent(m string) []string {
	var out []string
	for _, l := range f.rec.wire() {
		if strings.Contains(l, `"method":"`+m+`"`) {
			out = append(out, l)
		}
	}
	return out
}

// listOK runs a List that must succeed with want as its server block (nil: none) and one
// empty page per list, then runs the Result through surface.Build, which must accept it.
func listOK(t *testing.T, c *Client, want *surface.Server) *Result {
	t.Helper()
	res := listRaw(t, c, want)
	build(t, res)
	return res
}

// listRaw is listOK without surface.Build, for a server block whose refusal is Build's.
func listRaw(t *testing.T, c *Client, want *surface.Server) *Result {
	t.Helper()
	res, err := c.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !reflect.DeepEqual(res.Server, want) {
		t.Errorf("server = %s, want %s", serverText(res.Server), serverText(want))
	}
	if !reflect.DeepEqual(res.Pages, emptyPages) || res.Notes != nil {
		t.Errorf("pages %s, notes %q; want one empty page per list", pagesText(res.Pages), res.Notes)
	}
	return res
}

func serverText(s *surface.Server) string {
	if s == nil {
		return "nil"
	}
	return fmt.Sprintf("%+v", *s)
}

func pagesText(p surface.Pages) string {
	var b strings.Builder
	for _, l := range [][]json.RawMessage{p.Tools, p.Prompts, p.Resources, p.ResourceTemplates} {
		b.WriteString("[")
		for _, pg := range l {
			b.WriteString(string(pg[:min(len(pg), 200)]) + " ")
		}
		b.WriteString("]")
	}
	return b.String()
}

// build runs a Result through surface.Build as cli#13 will, so every listing fixture proves
// its output is what the surface layer takes.
func build(t *testing.T, res *Result) *surface.File {
	t.Helper()
	f, err := surface.Build(surface.MethodDump, "default", surface.DefaultView, "run-1", surface.Producer{Name: "fastassert", Version: "dev"}, res.Server, res.Pages)
	if err != nil {
		t.Fatalf("surface.Build: %v", err)
	}
	return f
}

// listFails checks a failed List: no Result, an *Error with the code, and never a raw
// JSON-RPC error response anywhere in the chain.
func listFails(t *testing.T, c *Client, ctx context.Context, code int) error {
	t.Helper()
	res, err := c.List(ctx)
	if res != nil {
		t.Errorf("partial result %+v", res)
	}
	wantCode(t, err, code)
	var rpc *rpcError
	if errors.As(err, &rpc) {
		t.Errorf("a raw rpcError escaped List: %v", err)
	}
	if len(err.Error()) > maxErrorText {
		t.Errorf("error text is %d bytes", len(err.Error()))
	}
	return err
}

// Hostile first: a server that crashes on discover and again on initialize gets exactly two
// starts, the first reaped before the second, and exit 3.
func TestListCrashOnDiscoverAndInitialize(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, "era/exit/exit")
		_ = listFails(t, New(f.start, roomy), context.Background(), 3)
		f.check(2, wireDiscover, wireInitialize)
	})
}

// -32022 means the server is modern but shares no version with us: no fallback (C4).
func TestListUnsupportedVersionNoFallback(t *testing.T) {
	f := newFixture(t, "era/e32022/result")
	err := listFails(t, New(f.start, roomy), context.Background(), 3)
	if !strings.Contains(err.Error(), "2026-07-28") {
		t.Errorf("error does not name our version: %v", err)
	}
	f.check(1, wireDiscover)
}

func TestListLegacyVersionMustBeKnown(t *testing.T) {
	for _, v := range []string{`"2025-11-25"`, `"2025-06-18"`, `"2025-03-26"`, `"2024-11-05"`} {
		t.Run(v, func(t *testing.T) {
			f := newFixture(t, "era/e32601/result", withEnv(envFakeInit, `{"protocolVersion":`+v+`,"capabilities":{},"serverInfo":{"name":"n","version":"v"}}`))
			listOK(t, New(f.start, roomy), &surface.Server{Name: "n", Version: "v", ProtocolVersion: strings.Trim(v, `"`)})
			f.check(2, cat([]string{wireDiscover}, wireLegacy)...)
		})
	}
	for _, v := range []string{`"2099-01-01"`, `"2026-07-28"`, `""`, `"2025-11-25 "`, `"2025-11-25\u0000"`, `20251125`, `null`, `["2025-11-25"]`} {
		t.Run(v, func(t *testing.T) {
			f := newFixture(t, "era/e32601/result", withEnv(envFakeInit, `{"protocolVersion":`+v+`,"capabilities":{},"serverInfo":{"name":"n","version":"v"}}`))
			_ = listFails(t, New(f.start, roomy), context.Background(), 3)
			f.check(2, wireDiscover, wireInitialize) // no notifications/initialized after a refusal
		})
	}
}

func TestListInitializeResultShape(t *testing.T) {
	refused := map[string]string{
		"not an object":       `[]`,
		"null":                `null`,
		"no version":          `{"capabilities":{},"serverInfo":{"name":"n","version":"v"}}`,
		"mixed-case key":      `{"ProtocolVersion":"2025-11-25","serverInfo":{"name":"n","version":"v"}}`,
		"serverInfo string":   `{"protocolVersion":"2025-11-25","serverInfo":"n"}`,
		"serverInfo null":     `{"protocolVersion":"2025-11-25","serverInfo":null}`,
		"name not a string":   `{"protocolVersion":"2025-11-25","serverInfo":{"name":7,"version":"v"}}`,
		"version not string":  `{"protocolVersion":"2025-11-25","serverInfo":{"name":"n","version":null}}`,
		"input_required kept": `{"resultType":"input_required"}`, // legacy has no resultType: refused as no version
	}
	for name, body := range refused {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "era/e32601/result", withEnv(envFakeInit, body))
			_ = listFails(t, New(f.start, roomy), context.Background(), 3)
			f.check(2, wireDiscover, wireInitialize)
		})
	}
	t.Run("serverInfo missing", func(t *testing.T) {
		f := newFixture(t, "era/e32601/result", withEnv(envFakeInit, `{"protocolVersion":"2025-11-25"}`))
		listOK(t, New(f.start, roomy), nil)
	})
	// serverInfo present but without a usable name and version is the same as none (Ruling).
	for name, info := range map[string]string{
		"empty object":  `{}`,
		"name only":     `{"name":"n"}`,
		"version only":  `{"version":"v"}`,
		"empty name":    `{"name":"","version":"v"}`,
		"empty version": `{"name":"n","version":""}`,
	} {
		t.Run("serverInfo "+name, func(t *testing.T) {
			f := newFixture(t, "era/e32601/result", withEnv(envFakeInit, `{"protocolVersion":"2025-11-25","serverInfo":`+info+`}`))
			listOK(t, New(f.start, roomy), nil)
		})
	}
}

// An initialize answered with a JSON-RPC error is exit 3 as an *Error, never the rpcError.
func TestListInitializeErrorResponse(t *testing.T) {
	f := newFixture(t, "era/e32601/e32601")
	_ = listFails(t, New(f.start, roomy), context.Background(), 3)
	f.check(2, wireDiscover, wireInitialize)
}

func TestListDiscoverResultShape(t *testing.T) {
	// Not a DiscoverResult at all: a malformed reply, so the client falls back (C4).
	fallback := map[string]string{
		"array":             `[]`,
		"string":            `"2026-07-28"`,
		"empty object":      `{}`,
		"versions null":     `{"supportedVersions":null}`,
		"versions string":   `{"supportedVersions":"2026-07-28"}`,
		"versions numbers":  `{"supportedVersions":[20260728]}`,
		"versions mixed":    `{"supportedVersions":["2026-07-28",1]}`,
		"mixed-case key":    `{"SupportedVersions":["2026-07-28"]}`,
		"input_required":    `{"resultType":"input_required","supportedVersions":["2026-07-28"]}`,
		"resultType number": `{"resultType":1,"supportedVersions":["2026-07-28"]}`,
	}
	for name, body := range fallback {
		t.Run("fallback/"+name, func(t *testing.T) {
			f := newFixture(t, "era/result/result", withEnv(envFakeDiscover, body))
			listOK(t, New(f.start, roomy), serverLegacy)
			f.check(2, cat([]string{wireDiscover}, wireLegacy)...)
		})
	}
	// A DiscoverResult without our version is the same as -32022: exit 3, no fallback.
	noCommon := map[string]string{
		"empty":       `{"supportedVersions":[]}`,
		"legacy only": `{"supportedVersions":["2025-11-25"]}`,
		"near miss":   `{"supportedVersions":["2026-07-28 ","2026-07-29"]}`,
		"other case":  `{"supportedVersions":["2026-07-28T"]}`,
	}
	for name, body := range noCommon {
		t.Run("exit3/"+name, func(t *testing.T) {
			f := newFixture(t, "era/result/result", withEnv(envFakeDiscover, body))
			_ = listFails(t, New(f.start, roomy), context.Background(), 3)
			f.check(1, wireDiscover)
		})
	}
	// Modern, but a server block of the wrong type: exit 3, no fallback.
	badInfo := map[string]string{
		"meta array":       `{"supportedVersions":["2026-07-28"],"_meta":[]}`,
		"meta null":        `{"supportedVersions":["2026-07-28"],"_meta":null}`,
		"serverInfo array": `{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":[]}}`,
		"name number":      `{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":1}}}`,
		"version object":   `{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"n","version":{}}}}`,
	}
	for name, body := range badInfo {
		t.Run("badinfo/"+name, func(t *testing.T) {
			f := newFixture(t, "era/result/result", withEnv(envFakeDiscover, body))
			_ = listFails(t, New(f.start, roomy), context.Background(), 3)
			f.check(1, wireDiscover)
		})
	}
	// No serverInfo, or one without a usable name and version: no server block, and
	// surface.Build accepts the Result (ADR-9: server is optional).
	none := []string{
		`{"supportedVersions":["2026-07-28"]}`,
		`{"supportedVersions":["2026-07-28"],"_meta":{}}`,
		`{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"n"},"other":1}}`,
		`{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"","version":""}}}`,
		`{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/ServerInfo":{"name":"n","version":"v"}}}`,
	}
	for _, body := range none {
		t.Run("none/"+body, func(t *testing.T) {
			f := newFixture(t, "era/result/result", withEnv(envFakeDiscover, body))
			listOK(t, New(f.start, roomy), nil)
			f.check(1, wireModern...)
		})
	}
	// Server strings pass through raw; surface.Build judges them, encode escapes them.
	t.Run("raw strings", func(t *testing.T) {
		f := newFixture(t, "era/result/result", withEnv(envFakeDiscover, `{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"\u001b]0;evil\u0007","version":"../../etc/passwd"}}}`))
		res := listRaw(t, New(f.start, roomy), &surface.Server{Name: "\x1b]0;evil\x07", Version: "../../etc/passwd", ProtocolVersion: "2026-07-28"})
		if _, err := surface.Build(surface.MethodDump, "default", surface.DefaultView, "run-1", surface.Producer{Name: "fastassert", Version: "dev"}, res.Server, res.Pages); err == nil {
			t.Error("surface.Build accepted a control character in the server name")
		}
		f.check(1, wireModern...)
	})
}

// A cap during server/discover is final (security review): a reply over the line cap gets no
// restart and exit 4. A budget expiry still falls back (TestListLegacySilentFallsBackAfterBudget).
func TestListDiscoverCapNoFallback(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, "era/bigline/result")
		err := listFails(t, New(f.start, bulky), context.Background(), 4)
		if errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "longer than") {
			t.Errorf("err = %v, want the line cap", err)
		}
		f.check(1, wireDiscover)
	})
}

// The cached modern server block is copied per Result: a caller changing one cannot change
// the next.
func TestListCachedServerIsCopied(t *testing.T) {
	f := newFixture(t, modernMode)
	c := New(f.start, roomy)
	first := listOK(t, c, serverModern)
	first.Server.Name = "changed"
	listOK(t, c, serverModern)
}

// A server that never answers discover falls back once the startup budget is spent.
func TestListLegacySilentFallsBackAfterBudget(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, "era/silent/result")
		t0 := time.Now()
		listOK(t, New(f.start, Options{StartupTimeout: 2 * budget, RequestTimeout: budget}), serverLegacy)
		if el := time.Since(t0); el < 2*budget || el > 4*budget+slack {
			t.Errorf("took %v, want the discover budget (%v) and one fast handshake", el, 2*budget)
		}
		f.check(2, cat([]string{wireDiscover}, wireLegacy)...)
	})
}

// A slow start inside the 15 s default is fine: the one real wait in the suite (F6).
func TestListSlowStartWithinDefaultBudget(t *testing.T) {
	f := newFixture(t, "era/result/e32601", withEnv(envFakeDelay, "4s"))
	t0 := time.Now()
	listOK(t, New(f.start, Options{}), serverModern)
	if el := time.Since(t0); el < 4*time.Second {
		t.Errorf("took %v; the fixture did not delay", el)
	}
	f.check(1, wireModern...)
}

// A start slower than the budget looks like a silent legacy server: fall back, and when the
// second start is just as slow, the budget ends it (exit 4, two starts, no initialized).
func TestListSlowStartPastBudgetFallsBack(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, "era/result/result", withEnv(envFakeDelay, "4s"))
		t0 := time.Now()
		err := listFails(t, New(f.start, Options{StartupTimeout: budget, RequestTimeout: budget}), context.Background(), 4)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("cause: %v", err)
		}
		if el := time.Since(t0); el < 2*budget || el > 2*budget+slack {
			t.Errorf("took %v, want two startup budgets of %v", el, budget)
		}
		f.check(2, wireDiscover, wireInitialize)
	})
}

// The caller's ctx ending is a budget for the whole List: no restart after it (C10).
func TestListCallerCancelDuringDiscoverNoRestart(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, "era/silent/result")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		time.AfterFunc(budget, cancel)
		err := listFails(t, New(f.start, roomy), ctx, 4)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cause: %v", err)
		}
		f.check(1, wireDiscover)
	})
}

func TestListCancelledBeforeStart(t *testing.T) {
	f := newFixture(t, "era/result/result")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := listFails(t, New(f.start, roomy), ctx, 4)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cause: %v", err)
	}
	f.check(0)
}

// A StartFunc failure is not a server answer: no restart. Its own *Error passes through.
func TestListStartFailure(t *testing.T) {
	boom := errors.New("boom")
	own := capErr("cli#13 says no")
	for name, c := range map[string]struct {
		err  error
		code int
	}{"plain error": {boom, 3}, "own *Error": {own, 4}, "nil conn": {nil, 3}} {
		t.Run(name, func(t *testing.T) {
			n := 0
			start := func(context.Context) (Conn, error) { n++; return nil, c.err }
			err := listFails(t, New(start, roomy), context.Background(), c.code)
			if n != 1 {
				t.Errorf("StartFunc called %d times, want 1", n)
			}
			if strings.Contains(err.Error(), "boom") {
				t.Errorf("start error text leaked into Msg: %v", err)
			}
			if c.err != nil && !errors.Is(err, c.err) {
				t.Errorf("cause lost: %v", err)
			}
		})
	}
}

// A failed restart is still one restart: the second StartFunc failing ends the List.
func TestListRestartStartFailure(t *testing.T) {
	f := newFixture(t, "era/e32601/result")
	n := 0
	start := func(ctx context.Context) (Conn, error) {
		if n++; n == 2 {
			return nil, errors.New("no more")
		}
		return f.start(ctx)
	}
	_ = listFails(t, New(start, roomy), context.Background(), 3)
	if n != 2 {
		t.Errorf("StartFunc called %d times, want 2", n)
	}
	f.check(1, wireDiscover)
}

func TestListModern(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, "era/result/e32601")
		listOK(t, New(f.start, roomy), serverModern)
		f.check(1, wireModern...)
	})
}

func TestListLegacyAfterMethodNotFound(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, "era/e32601/result")
		listOK(t, New(f.start, roomy), serverLegacy)
		f.check(2, cat([]string{wireDiscover}, wireLegacy)...)
	})
}

func TestListLegacyCrashOnDiscover(t *testing.T) {
	f := newFixture(t, "era/exit/result")
	listOK(t, New(f.start, roomy), serverLegacy)
	f.check(2, cat([]string{wireDiscover}, wireLegacy)...)
}

// A server that speaks both eras is modern: discover wins, initialize is never sent.
func TestListDualEraIsModern(t *testing.T) {
	f := newFixture(t, "era/result/result")
	listOK(t, New(f.start, roomy), serverModern)
	f.check(1, wireModern...)
}

// C4a: a modern era is cached; the next List starts one server and sends no discover.
func TestListCachesModernEra(t *testing.T) {
	f := newFixture(t, "era/result/e32601")
	c := New(f.start, roomy)
	listOK(t, c, serverModern)
	listOK(t, c, serverModern)
	f.check(2, cat(wireModern, listsModern(1))...)
}

// C4a: a legacy era is cached; the next List skips discover and the restart but still runs
// the handshake on its new server.
func TestListCachesLegacyEra(t *testing.T) {
	f := newFixture(t, "era/e32601/result")
	c := New(f.start, roomy)
	listOK(t, c, serverLegacy)
	listOK(t, c, serverLegacy)
	f.check(3, cat([]string{wireDiscover}, wireLegacy, wireLegacy)...)
}

// C4a: a cached legacy era whose next server crashes on initialize ends that List with exit 3
// after exactly one start, and sends no discover: the cache skips the probe, not the handshake.
func TestListCachedLegacyThenCrashOnInitialize(t *testing.T) {
	first := newFixture(t, "era/e32601/result")
	second := newFixture(t, "era/e32601/exit")
	use := first
	c := New(func(ctx context.Context) (Conn, error) { return use.start(ctx) }, roomy)
	listOK(t, c, serverLegacy)
	use = second
	_ = listFails(t, c, context.Background(), 3)
	first.check(2, cat([]string{wireDiscover}, wireLegacy)...)
	second.check(1, wireInitialize)
}

// A failed detection caches nothing: the next List detects again.
func TestListFailureCachesNothing(t *testing.T) {
	f := newFixture(t, "era/e32022/result")
	c := New(f.start, roomy)
	_ = listFails(t, c, context.Background(), 3)
	_ = listFails(t, c, context.Background(), 3)
	f.check(2, wireDiscover, wireDiscover)
}

func TestNewDefaults(t *testing.T) {
	for _, o := range []Options{{}, {StartupTimeout: -1, RequestTimeout: -1}} {
		c := New(nil, o)
		if c.opts.StartupTimeout != 15*time.Second || c.opts.RequestTimeout != 10*time.Second {
			t.Errorf("New(%+v) budgets = %+v, want 15s and 10s", o, c.opts)
		}
	}
	if c := New(nil, Options{StartupTimeout: time.Second, RequestTimeout: 2 * time.Second}); c.opts.StartupTimeout != time.Second || c.opts.RequestTimeout != 2*time.Second {
		t.Errorf("budgets not kept: %+v", c.opts)
	}
}

// ---- Listing (C11, C12, C14) ----

// modernMode answers discover with fakeDiscover (or FASTASSERT_FAKE_DISCOVER) and refuses
// initialize; legacyMode is the reverse.
const (
	modernMode = "era/result/e32601"
	legacyMode = "era/e32601/result"
)

// discoverWithCaps is a modern discover result declaring caps.
func discoverWithCaps(caps string) string {
	return `{"supportedVersions":["2026-07-28"],"capabilities":` + caps + `,"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-fake","version":"2.0.0"}}}`
}

// initWithCaps is a legacy initialize result declaring caps.
func initWithCaps(caps string) string {
	return `{"protocolVersion":"2025-11-25","capabilities":` + caps + `,"serverInfo":{"name":"legacy-fake","version":"1.0.0"}}`
}

func evidence(f *surface.File, rule string) []surface.Evidence {
	var out []surface.Evidence
	for _, e := range f.Evidence {
		if e.RuleID == rule {
			out = append(out, e)
		}
	}
	return out
}

// listed runs one successful List and its surface.Build.
func listed(t *testing.T, f *fixture) (*Result, *surface.File) {
	t.Helper()
	res, err := New(f.start, roomy).List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return res, build(t, res)
}

// Hostile first: every way a listing can go wrong ends the List with no Result and every
// child reaped.
func TestListHostileListingFails(t *testing.T) {
	cases := map[string]struct {
		mode, scenario string
		code           int
	}{
		"conn closed mid-listing":        {modernMode, "closemid", 3},
		"conn closed mid-listing/legacy": {legacyMode, "closemid", 3},
		"other error response":           {modernMode, "error", 3},
		"-32601 on page 2":               {modernMode, "nfpage2", 3},
		"-32601 on templates page 2":     {modernMode, "nftemplates2", 3},
		"another error on templates":     {modernMode, "errtemplates", 3},
		"nextCursor not a string":        {modernMode, "badcursor", 3},
		"result not an object":           {modernMode, "notobject", 3},
		"input_required on page 2":       {modernMode, "inputreq", 3},
		"unknown scenario error":         {legacyMode, "no-such-scenario", 3},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			noLeak(t, func() {
				f := newFixture(t, c.mode, withEnv(envFakeList, c.scenario))
				_ = listFails(t, New(f.start, roomy), context.Background(), c.code)
				f.reaped(map[string]int{modernMode: 1, legacyMode: 2}[c.mode])
			})
		})
	}
}

// maxErrorText is the real bound on an error's text: a fixed message plus at most 256 bytes
// of server text, cut before quoting, which %q can grow fourfold ("\x1b" is four bytes).
const maxErrorText = 1100

// A 256-byte error.message of ESC bytes, cut and then quoted, stays within maxErrorText.
func TestListControlByteErrorBound(t *testing.T) {
	f := newFixture(t, modernMode, withEnv(envFakeList, "escerror"))
	err := listFails(t, New(f.start, roomy), context.Background(), 3)
	if n := strings.Count(err.Error(), `\x1b`); n != maxServerString {
		t.Errorf("error carries %d quoted ESC bytes, want %d", n, maxServerString)
	}
	if strings.Contains(err.Error(), "\x1b") {
		t.Error("a raw ESC byte reached the error text")
	}
	t.Logf("error text: %d bytes", len(err.Error()))
}

// A 16 MiB error.message reaches the error text cut to 256 bytes, quoted.
func TestListHugeErrorMessageIsCut(t *testing.T) {
	f := newFixture(t, modernMode, withEnv(envFakeList, "bigerror"))
	err := listFails(t, New(f.start, bulky), context.Background(), 3)
	if n := strings.Count(err.Error(), "x"); n == 0 || n > maxServerString {
		t.Errorf("error carries %d bytes of the server's message, want 1 to %d: %.300s", n, maxServerString, err)
	}
	if !strings.Contains(err.Error(), "tools/list") {
		t.Errorf("error does not name the method: %.300s", err)
	}
}

// RequestTimeout bounds every page: a server that stops answering mid-listing is exit 4 on
// time, and so is the caller's ctx ending (C10).
func TestListRequestBudget(t *testing.T) {
	noLeak(t, func() {
		f := newFixture(t, modernMode, withEnv(envFakeList, "silent"))
		t0 := time.Now()
		err := listFails(t, New(f.start, Options{StartupTimeout: 5 * time.Second, RequestTimeout: budget}), context.Background(), 4)
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "tools/list") {
			t.Errorf("err = %v", err)
		}
		if el := time.Since(t0); el < budget || el > budget+slack {
			t.Errorf("took %v, want one request budget of %v", el, budget)
		}
		f.reaped(1)
	})
	noLeak(t, func() {
		f := newFixture(t, legacyMode, withEnv(envFakeList, "silent"))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		time.AfterFunc(budget, cancel)
		err := listFails(t, New(f.start, roomy), ctx, 4)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
		f.reaped(2)
	})
}

// A tool named like a path passes through raw: surface.Build, not the client, skips it.
func TestListPassesHostileNamesRaw(t *testing.T) {
	f := newFixture(t, modernMode, withEnv(envFakeList, "passwd"))
	res, file := listed(t, f)
	if len(res.Pages.Tools) != 1 || !strings.Contains(string(res.Pages.Tools[0]), `"name":"../../etc/passwd"`) {
		t.Fatalf("tools pages = %s", pagesText(res.Pages))
	}
	ev := evidence(file, surface.RuleToolNameInvalid)
	if len(ev) != 1 || ev[0].Key != "../../etc/passwd" {
		t.Errorf("evidence = %+v", file.Evidence)
	}
}

// 250 tools over 25 pages and prompts over 2, in both eras: every page kept in order, each
// follow-up request carries exactly the cursor it was given.
func TestListPaginates(t *testing.T) {
	for _, c := range []struct {
		mode, first, second string
	}{
		{modernMode,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":` + wireMeta + `}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":` + wireMeta + `,"cursor":"p1"}}`},
		{legacyMode,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"p1"}}`},
	} {
		t.Run(c.mode, func(t *testing.T) {
			f := newFixture(t, c.mode, withEnv(envFakeList, "many"))
			res, file := listed(t, f)
			if len(res.Pages.Tools) != 25 || len(res.Pages.Prompts) != 2 || len(res.Pages.Resources) != 1 || len(res.Pages.ResourceTemplates) != 1 {
				t.Fatalf("page counts: %d %d %d %d", len(res.Pages.Tools), len(res.Pages.Prompts), len(res.Pages.Resources), len(res.Pages.ResourceTemplates))
			}
			if len(file.Tools) != 250 || len(file.Prompts) != 2 || len(file.Evidence) != 0 || res.Notes != nil {
				t.Errorf("built %d tools, %d prompts, evidence %+v, notes %q", len(file.Tools), len(file.Prompts), file.Evidence, res.Notes)
			}
			tools := f.sent("tools/list")
			if len(tools) != 25 || tools[0] != c.first || tools[1] != c.second {
				t.Errorf("tools/list requests: %d\n%s\n%s", len(tools), tools[0], tools[1])
			}
			if !strings.Contains(tools[24], `"cursor":"p24"`) {
				t.Errorf("last request: %s", tools[24])
			}
			if got := f.sent("prompts/list"); len(got) != 2 || !strings.Contains(got[1], `"cursor":"q1"`) {
				t.Errorf("prompts/list requests: %q", got)
			}
			// The lists go in C11 order, each to the end before the next starts.
			var order []string
			for _, l := range f.rec.wire() {
				for _, m := range listMethods {
					if strings.Contains(l, `"method":"`+m+`"`) && (len(order) == 0 || order[len(order)-1] != m) {
						order = append(order, m)
					}
				}
			}
			if strings.Join(order, " ") != strings.Join(listMethods, " ") {
				t.Errorf("list order %q", order)
			}
			f.reaped(map[string]int{modernMode: 1, legacyMode: 2}[c.mode])
		})
	}
}

// Every stopped listing keeps all its pages; the last still carries its nextCursor, so
// surface.Build records the listing as incomplete (C12).
func TestListStoppedListingKeepsPagesWithEvidence(t *testing.T) {
	for name, c := range map[string]struct {
		scenario string
		pages    int
	}{
		"cursor cycle A B A":    {"cycle", 3},
		"501 pages stop at 500": {"pages501", 500},
		"cursor over 64 KiB":    {"bigcursor", 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, modernMode, withEnv(envFakeList, c.scenario))
			res, file := listed(t, f)
			if len(res.Pages.Tools) != c.pages || len(f.sent("tools/list")) != c.pages {
				t.Fatalf("kept %d pages after %d requests, want %d", len(res.Pages.Tools), len(f.sent("tools/list")), c.pages)
			}
			if len(file.Tools) != c.pages {
				t.Errorf("built %d tools, want %d", len(file.Tools), c.pages)
			}
			ev := evidence(file, surface.RulePaginationUnbounded)
			if len(ev) != 1 || ev[0].Kind != "tools" {
				t.Errorf("evidence = %+v, want one pagination-unbounded for tools", file.Evidence)
			}
			if res.Notes != nil {
				t.Errorf("notes %q", res.Notes)
			}
		})
	}
}

// Listings that end normally: "" is followed (not end of results), a 64 KiB cursor is
// followed, null ends, and a mixed-case NextCursor is not a cursor (exact-case keys).
func TestListCompleteListings(t *testing.T) {
	for name, c := range map[string]struct {
		scenario string
		pages    int
		cursor   string // in the second tools/list request, if any
	}{
		"empty cursor followed":       {"emptycursor", 2, `"cursor":""`},
		"64 KiB cursor followed":      {"maxcursor", 2, `"cursor":"` + strings.Repeat("c", 64<<10) + `"`},
		"null cursor ends":            {"nullcursor", 1, ""},
		"exactly 500 pages ends":      {"pages500", 500, `"cursor":"c1"`},
		"mixed-case NextCursor ended": {"mixedcase", 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, modernMode, withEnv(envFakeList, c.scenario))
			res, file := listed(t, f)
			sent := f.sent("tools/list")
			if len(res.Pages.Tools) != c.pages || len(sent) != c.pages {
				t.Fatalf("kept %d pages after %d requests, want %d", len(res.Pages.Tools), len(sent), c.pages)
			}
			if c.cursor != "" && !strings.HasSuffix(sent[1], ","+c.cursor+"}}") {
				t.Errorf("second request %.200s does not end with the cursor", sent[1])
			}
			if len(file.Evidence) != 0 {
				t.Errorf("evidence = %+v", file.Evidence)
			}
		})
	}
}

// C11: all four lists are sent whatever the capabilities say. -32601 on an undeclared
// capability is an empty list with a Note; capability keys match exactly.
func TestListUndeclaredCapabilityNotFoundIsNote(t *testing.T) {
	allNF := "nf:tools,prompts,resources,resourceTemplates"
	for name, c := range map[string]struct {
		mode, env, body, scenario string
		notes                     []string
		pages                     [4]int
	}{
		"modern none declared": {modernMode, envFakeDiscover, discoverWithCaps(`{}`), allNF,
			[]string{"tools: not supported, capability not declared", "prompts: not supported, capability not declared", "resources: not supported, capability not declared", "resourceTemplates: not supported, capability not declared"}, [4]int{}},
		"modern no capabilities key": {modernMode, envFakeDiscover, `{"supportedVersions":["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-fake","version":"2.0.0"}}}`, "nf:prompts",
			[]string{"prompts: not supported, capability not declared"}, [4]int{1, 0, 1, 1}},
		"modern capabilities not an object": {modernMode, envFakeDiscover, discoverWithCaps(`[]`), "nf:tools",
			[]string{"tools: not supported, capability not declared"}, [4]int{0, 1, 1, 1}},
		"modern mixed-case key is not declared": {modernMode, envFakeDiscover, discoverWithCaps(`{"Tools":{}}`), "nf:tools",
			[]string{"tools: not supported, capability not declared"}, [4]int{0, 1, 1, 1}},
		"modern templates without resources": {modernMode, envFakeDiscover, discoverWithCaps(`{"tools":{}}`), "nf:resourceTemplates",
			[]string{"resourceTemplates: not supported, capability not declared"}, [4]int{1, 1, 1, 0}},
		"legacy prompts undeclared": {legacyMode, envFakeInit, initWithCaps(`{"tools":{},"resources":{}}`), "nf:prompts",
			[]string{"prompts: not supported, capability not declared"}, [4]int{1, 0, 1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, c.mode, withEnv(c.env, c.body), withEnv(envFakeList, c.scenario))
			res, file := listed(t, f)
			got := [4]int{len(res.Pages.Tools), len(res.Pages.Prompts), len(res.Pages.Resources), len(res.Pages.ResourceTemplates)}
			if got != c.pages || !reflect.DeepEqual(res.Notes, c.notes) {
				t.Errorf("pages %v notes %q, want %v %q", got, res.Notes, c.pages, c.notes)
			}
			if len(file.Tools)+len(file.Prompts)+len(file.Resources) != 0 || len(file.Evidence) != 0 {
				t.Errorf("built surface not empty: %+v", file)
			}
			if n := len(f.sent("tools/list")) + len(f.sent("prompts/list")) + len(f.sent("resources/list")) + len(f.sent("resources/templates/list")); n != 4 {
				t.Errorf("%d list requests, want all 4 sent", n)
			}
		})
	}
}

// Servers declare resources without implementing resources/templates/list, which no capability
// names: -32601 on its first page is an empty list with a Note (cli#21).
func TestListTemplatesNotFoundIsNote(t *testing.T) {
	for name, c := range map[string]struct{ mode, env, body string }{
		"modern": {modernMode, envFakeDiscover, discoverWithCaps(`{"resources":{}}`)},
		"legacy": {legacyMode, envFakeInit, initWithCaps(`{"resources":{}}`)},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, c.mode, withEnv(c.env, c.body), withEnv(envFakeList, "nf:resourceTemplates"))
			res, _ := listed(t, f)
			want := []string{"resources/templates/list is not supported by this server; recorded as none"}
			if len(res.Pages.ResourceTemplates) != 0 || len(res.Pages.Resources) != 1 || !reflect.DeepEqual(res.Notes, want) {
				t.Errorf("pages %s notes %q, want %q", pagesText(res.Pages), res.Notes, want)
			}
		})
	}
}

// -32601 on any other list of a declared capability is a broken server: exit 3.
func TestListDeclaredCapabilityNotFoundFails(t *testing.T) {
	for name, c := range map[string]struct{ mode, env, body, scenario string }{
		"tools":            {modernMode, envFakeDiscover, discoverWithCaps(`{"tools":{}}`), "nf:tools"},
		"resources":        {modernMode, envFakeDiscover, discoverWithCaps(`{"resources":{}}`), "nf:resources"},
		"declared as null": {modernMode, envFakeDiscover, discoverWithCaps(`{"prompts":null}`), "nf:prompts"},
		"legacy resources": {legacyMode, envFakeInit, initWithCaps(`{"resources":{"subscribe":true}}`), "nf:resources"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, c.mode, withEnv(c.env, c.body), withEnv(envFakeList, c.scenario))
			err := listFails(t, New(f.start, roomy), context.Background(), 3)
			if !strings.Contains(err.Error(), "-32601") {
				t.Errorf("error: %v", err)
			}
		})
	}
}

// A capability left undeclared but answered anyway is kept: capabilities never filter.
func TestListUndeclaredButAnsweredIsKept(t *testing.T) {
	f := newFixture(t, modernMode, withEnv(envFakeDiscover, discoverWithCaps(`{}`)), withEnv(envFakeList, "passwd"))
	res, _ := listed(t, f)
	if len(res.Pages.Tools) != 1 || res.Notes != nil {
		t.Errorf("pages %s notes %q", pagesText(res.Pages), res.Notes)
	}
}

// A cached modern era keeps the first discover's capabilities for the next List's Notes.
func TestListCachedModernKeepsCapabilities(t *testing.T) {
	f := newFixture(t, modernMode, withEnv(envFakeDiscover, discoverWithCaps(`{}`)), withEnv(envFakeList, "nf:tools"))
	c := New(f.start, roomy)
	for range 2 {
		res, err := c.List(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Notes) != 1 || res.Notes[0] != "tools: not supported, capability not declared" {
			t.Errorf("notes %q", res.Notes)
		}
	}
	f.reaped(2)
}
