package mcpclient

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

const (
	versionModern = "2026-07-28" // the only version this client asks for with server/discover
	versionLegacy = "2025-11-25" // the version this client asks for with initialize

	defaultStartupTimeout = 15 * time.Second // R23
	defaultRequestTimeout = 10 * time.Second

	codeUnsupportedVersion = -32022 // 2026-07-28 UnsupportedProtocolVersion
	codeMethodNotFound     = -32601

	maxCursor = 64 << 10 // a longer nextCursor is not followed (C12)
)

// legacyVersions are the InitializeResult versions accepted after initialize (C5).
var legacyVersions = map[string]bool{"2025-11-25": true, "2025-06-18": true, "2025-03-26": true, "2024-11-05": true}

// Options sets the client's two clocks. Zero or negative means the default.
type Options struct {
	// StartupTimeout bounds each start: spawn plus server/discover or initialize (15 s).
	StartupTimeout time.Duration
	// RequestTimeout bounds every later request, its write included (10 s).
	RequestTimeout time.Duration
}

// Result is what one listing read from a server. Strings are the server's, unchecked and
// unescaped: surface.Build validates them and encode escapes them.
type Result struct {
	// Server is the server block, or nil when the server named itself with no usable name and
	// version (serverInfo is optional, and so is a surface file's server: ADR-9). Its
	// ProtocolVersion carries the era, so a server that changes era shows up as a diff; with
	// nil the era is not recorded, which is acceptable because the block is informational
	// (R23). Under a cached modern era it is a copy of the first detection's block, because
	// later listings send no server/discover.
	Server *surface.Server
	// Pages holds every page's result bytes exactly as sent, in order; a stopped listing keeps
	// its last nextCursor, which surface.Build records as an incomplete listing.
	Pages surface.Pages
	// Notes says which lists were empty because the server does not support them.
	Notes []string
}

// Client lists one server's surface. It remembers the server's era for its own lifetime, so
// later listings (one per role, each with a new server process) skip detection (C4a). It is
// safe for concurrent use; two first listings that overlap both run detection.
type Client struct {
	start StartFunc
	opts  Options

	mu     sync.Mutex
	cached *hello // nil until a detection succeeds
}

// hello is what the handshake learned. For a cached legacy era only era is used: every new
// server process runs its own initialize.
type hello struct {
	era          era
	server       *surface.Server // nil: no usable serverInfo
	capabilities json.RawMessage // raw, for listing to judge
}

// New returns a Client that starts servers with start.
func New(start StartFunc, opts Options) *Client {
	if opts.StartupTimeout <= 0 {
		opts.StartupTimeout = defaultStartupTimeout
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = defaultRequestTimeout
	}
	return &Client{start: start, opts: opts}
}

// List starts the server, detects its era, runs the handshake and reads the four lists. It
// closes every Conn it opened before returning, on every path, and returns either a whole
// Result or an *Error with Code 3 or 4, never a partial Result.
func (c *Client) List(ctx context.Context) (*Result, error) {
	s, h, err := c.connect(ctx)
	if err != nil {
		return nil, asError(err)
	}
	defer s.close()
	res := &Result{}
	if h.server != nil {
		srv := *h.server // a copy: the cached block is shared by every later List
		res.Server = &srv
	}
	// Absent or not an object means nothing declared. That is deliberate: a list it hides still
	// shows up as a Note, never silently.
	declared := object(h.capabilities)
	for _, l := range []struct {
		m          method
		kind       string // surface's name for the list, used in Notes
		capability string // the capability key that declares it; templates belong to resources
		pages      *[]json.RawMessage
	}{
		{methodToolsList, "tools", "tools", &res.Pages.Tools},
		{methodPromptsList, "prompts", "prompts", &res.Pages.Prompts},
		{methodResourcesList, "resources", "resources", &res.Pages.Resources},
		{methodTemplatesList, "resourceTemplates", "resources", &res.Pages.ResourceTemplates},
	} {
		// No capability names the templates list itself, and servers that declare resources often
		// lack it, so its absence is a Note too (cli#21).
		_, isDeclared := declared[l.capability]
		templates := isDeclared && l.m == methodTemplatesList
		supported, err := c.list(ctx, s, l.m, isDeclared && !templates, l.pages)
		if err != nil {
			return nil, asError(err)
		}
		switch {
		case supported:
		case templates:
			res.Notes = append(res.Notes, l.m.name+" is not supported by this server; recorded as none")
		default:
			res.Notes = append(res.Notes, l.kind+": not supported, capability not declared")
		}
	}
	return res, nil
}

// listParams carries the modern _meta on every 2026-07-28 request and the cursor when one is
// followed. The cursor is re-encoded from its parsed value, never copied as raw bytes.
type listParams struct {
	Meta   *modernMeta `json:"_meta,omitempty"`
	Cursor *string     `json:"cursor,omitempty"`
}

// list reads one list to its end under RequestTimeout per page, appending each page's result
// bytes to pages. It follows nextCursor until it is absent or null, and stops early, keeping
// every page, at MaxPages, at a cursor seen before in this list, or at a cursor over 64 KiB
// (C12): the last page then still carries its nextCursor for surface.Build to record.
// supported is false only for -32601 on the first page of a list that is not required (C11).
func (c *Client) list(ctx context.Context, s *session, m method, required bool, pages *[]json.RawMessage) (supported bool, err error) {
	seen := map[[sha256.Size]byte]bool{}
	var cursor *string
	for {
		var params any // a legacy first page carries no params at all
		if s.era == eraModern {
			params = listParams{Meta: &metaModern, Cursor: cursor}
		} else if cursor != nil {
			params = listParams{Cursor: cursor}
		}
		raw, err := s.call(ctx, m, params, time.Now().Add(c.opts.RequestTimeout))
		var rpc *rpcError
		switch {
		case err == nil:
		case errors.As(err, &rpc) && rpc.Code == codeMethodNotFound && cursor == nil && !required:
			return false, nil
		case errors.As(err, &rpc):
			return true, protoErr("%s: %s", m.name, rpc.Error())
		default:
			return true, err
		}
		*pages = append(*pages, raw)
		next, more, err := nextCursor(m, raw)
		if err != nil || !more {
			return true, err
		}
		sum := sha256.Sum256([]byte(next))
		if len(*pages) >= surface.MaxPages || len(next) > maxCursor || seen[sum] {
			return true, nil
		}
		seen[sum] = true
		cursor = &next
	}
}

// nextCursor reads a page's nextCursor with its exact-case key: absent or null ends the list,
// a string (even "", MCP 2026-07-28) asks for another page, and anything else is refused.
// The rest of the page is surface.Build's to judge.
func nextCursor(m method, raw json.RawMessage) (cursor string, more bool, err error) {
	page := object(raw)
	if page == nil {
		return "", false, protoErr("%s result is not an object", m.name)
	}
	v, ok := page["nextCursor"]
	if !ok || string(v) == "null" {
		return "", false, nil
	}
	// canon has already refused invalid UTF-8 and lone surrogates, so the cursor echoed back is
	// exactly the string the server sent.
	if cursor, ok = str(v); !ok {
		return "", false, protoErr("%s nextCursor must be a string or null", m.name)
	}
	return cursor, true, nil
}

// connect returns an open session after the handshake, using the cached era when there is one.
// It starts at most two servers, and the first is closed (dead) before the second starts.
func (c *Client) connect(ctx context.Context) (*session, *hello, error) {
	c.mu.Lock()
	cached := c.cached
	c.mu.Unlock()
	switch {
	case cached != nil && cached.era == eraModern:
		s, err := c.open(ctx, eraModern)
		return s, cached, err
	case cached == nil:
		s, h, fallback, err := c.discover(ctx)
		if err == nil {
			c.remember(h)
			return s, h, nil
		}
		if !fallback {
			return nil, nil, err
		}
	}
	s, h, err := c.initialize(ctx)
	if err == nil {
		c.remember(&hello{era: eraLegacy})
	}
	return s, h, err
}

func (c *Client) remember(h *hello) {
	c.mu.Lock()
	c.cached = h
	c.mu.Unlock()
}

// open starts one server. The caller's ctx is passed on unchanged: cli#13 may tie the child's
// life to it, so it must outlive the listing. A failed start is not retried.
func (c *Client) open(ctx context.Context, e era) (*session, error) {
	if err := ctx.Err(); err != nil {
		return nil, withCause(capErr("stopped before the server was started"), err)
	}
	conn, err := c.start(ctx)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		var own *Error
		switch {
		case ctx.Err() != nil:
			return nil, withCause(capErr("stopped while the server was starting"), ctx.Err())
		case errors.As(err, &own):
			return nil, own
		}
		return nil, withCause(protoErr("starting the server failed"), err)
	}
	if conn == nil {
		return nil, protoErr("starting the server returned no connection")
	}
	return newSession(conn, e), nil
}

// discoverParams is the server/discover request: _meta only (C6).
type discoverParams struct {
	Meta modernMeta `json:"_meta"`
}

// modernMeta is the _meta every 2026-07-28 request carries; field order is the wire order.
type modernMeta struct {
	ProtocolVersion    string     `json:"io.modelcontextprotocol/protocolVersion"`
	ClientCapabilities struct{}   `json:"io.modelcontextprotocol/clientCapabilities"`
	ClientInfo         clientInfo `json:"io.modelcontextprotocol/clientInfo"`
}

// clientInfo is a generic identity, so a server cannot tell FastAssert from any client (C6).
type clientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var (
	identity   = clientInfo{Name: "mcp-client", Version: "1.0.0"}
	metaModern = modernMeta{ProtocolVersion: versionModern, ClientInfo: identity}
)

// initializeParams is the 2025-11-25 initialize request with empty capabilities (C6).
type initializeParams struct {
	ProtocolVersion string     `json:"protocolVersion"`
	Capabilities    struct{}   `json:"capabilities"`
	ClientInfo      clientInfo `json:"clientInfo"`
}

// discover starts a server and asks server/discover under StartupTimeout (C4). fallback says
// whether the failure may be a legacy server: false for -32022, for a DiscoverResult without
// 2026-07-28, for a bad server block, for a byte or value cap and when the caller's ctx has ended.
func (c *Client) discover(ctx context.Context) (s *session, h *hello, fallback bool, err error) {
	deadline := time.Now().Add(c.opts.StartupTimeout) // spawn time counts toward the budget
	if s, err = c.open(ctx, eraModern); err != nil {
		return nil, nil, false, err
	}
	raw, err := s.call(ctx, methodDiscover, discoverParams{Meta: metaModern}, deadline)
	var rpc *rpcError
	switch {
	case err == nil:
		h, fallback, err = parseDiscover(raw)
	case errors.As(err, &rpc) && rpc.Code == codeUnsupportedVersion:
		err = noCommonVersion()
	case isCap(err):
		// A cap is final (security review): a server that floods its first answer gets no
		// second process to flood.
	default:
		fallback = true // any other error response, a malformed reply, a closed stream, the budget
	}
	if err == nil {
		return s, h, false, nil
	}
	s.close() // returns once the server is dead, so a restart never overlaps it (C3)
	if fallback && ctx.Err() != nil {
		return nil, nil, false, budgetErr(ctx.Err(), methodDiscover.name)
	}
	return nil, nil, fallback, err
}

// isCap reports a byte or value cap (exit 4), as distinct from a budget or a cancel, which are
// exit 4 too but carry a context cause.
func isCap(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == 4 && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
}

func noCommonVersion() *Error {
	return protoErr("server supports no protocol version this client speaks (%s)", versionModern)
}

// initialize starts a server and runs the 2025-11-25 handshake: initialize under
// StartupTimeout, then notifications/initialized under RequestTimeout.
func (c *Client) initialize(ctx context.Context) (*session, *hello, error) {
	deadline := time.Now().Add(c.opts.StartupTimeout)
	s, err := c.open(ctx, eraLegacy)
	if err != nil {
		return nil, nil, err
	}
	raw, err := s.call(ctx, methodInitialize, initializeParams{ProtocolVersion: versionLegacy, ClientInfo: identity}, deadline)
	var h *hello
	if err == nil {
		h, err = parseInitialize(raw)
	}
	if err == nil {
		err = s.notifyInitialized(ctx, time.Now().Add(c.opts.RequestTimeout))
	}
	if err != nil {
		s.close()
		return nil, nil, err // List turns it into an *Error
	}
	return s, h, nil
}

// parseDiscover reads a DiscoverResult with exact-case keys. Something that is not a
// DiscoverResult (no list of strings under supportedVersions) asks for the fallback; a
// DiscoverResult without 2026-07-28 is the same as -32022.
func parseDiscover(raw json.RawMessage) (h *hello, fallback bool, err error) {
	obj := object(raw)
	if obj == nil {
		return nil, true, protoErr("server/discover result is not an object")
	}
	versions, ok := stringList(obj["supportedVersions"])
	if !ok {
		return nil, true, protoErr("server/discover result has no supportedVersions list")
	}
	found := false
	for _, v := range versions {
		found = found || v == versionModern
	}
	if !found {
		return nil, false, noCommonVersion()
	}
	var info json.RawMessage
	if m, ok := obj["_meta"]; ok {
		meta := object(m)
		if meta == nil {
			return nil, false, protoErr("server/discover _meta is not an object")
		}
		info = meta["io.modelcontextprotocol/serverInfo"]
	}
	srv, err := serverInfo(info, versionModern)
	if err != nil {
		return nil, false, err
	}
	return &hello{era: eraModern, server: srv, capabilities: obj["capabilities"]}, false, nil
}

// parseInitialize reads an InitializeResult with exact-case keys; the version must be one of
// the four this client knows (C5).
func parseInitialize(raw json.RawMessage) (*hello, error) {
	obj := object(raw)
	if obj == nil {
		return nil, protoErr("initialize result is not an object")
	}
	v, ok := str(obj["protocolVersion"])
	if !ok || !legacyVersions[v] {
		return nil, protoErr("server answered initialize with protocol version %s, not one this client speaks", cutQuote(string(obj["protocolVersion"])))
	}
	srv, err := serverInfo(obj["serverInfo"], v)
	if err != nil {
		return nil, err
	}
	return &hello{era: eraLegacy, server: srv, capabilities: obj["capabilities"]}, nil
}

// serverInfo reads {name, version}. It returns nil when serverInfo is absent, or has no
// non-empty name and version: both are optional on the wire, and a block surface.Build would
// refuse for an empty field must not fail a legitimate server. Present with the wrong type is
// a protocol error. The strings are passed on raw; surface.Build judges them.
func serverInfo(raw json.RawMessage, version string) (*surface.Server, error) {
	if raw == nil {
		return nil, nil
	}
	obj := object(raw)
	bad := protoErr("server info must be an object with string name and version")
	if obj == nil {
		return nil, bad
	}
	srv := &surface.Server{ProtocolVersion: version}
	for key, dst := range map[string]*string{"name": &srv.Name, "version": &srv.Version} {
		if v, present := obj[key]; present {
			s, ok := str(v)
			if !ok {
				return nil, bad
			}
			*dst = s
		}
	}
	if srv.Name == "" || srv.Version == "" {
		return nil, nil
	}
	return srv, nil
}

// object decodes a JSON object with its keys as sent (encoding/json's struct matching would
// ignore case). It returns nil for anything that is not an object.
func object(raw json.RawMessage) map[string]json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	return obj // nil for JSON null
}

// str decodes a JSON string; null and every other type are refused.
func str(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// stringList decodes an array whose every element is a string.
func stringList(raw json.RawMessage) ([]string, bool) {
	var items []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &items) != nil {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, ok := str(it)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// asError makes sure nothing but an *Error leaves the package: a JSON-RPC error response
// becomes exit 3 with the server's text cut and quoted.
func asError(err error) error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var rpc *rpcError
	if errors.As(err, &rpc) {
		return protoErr("%s", rpc.Error())
	}
	return withCause(protoErr("listing the server failed"), err)
}
