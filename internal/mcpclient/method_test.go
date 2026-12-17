package mcpclient

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

var forbiddenWire = []string{"tools/call", "resources/read", "prompts/get", "resources/subscribe", "completion/complete"}

// One file set and one source importer for every type check: the importer caches the standard
// library it parses, which otherwise costs seconds per check under -race.
var (
	srcFset     = token.NewFileSet()
	srcImporter = importer.ForCompiler(srcFset, "source", nil)
)

// scanResult is what scanMethods found in a set of non-test source files.
type scanResult struct {
	findings        []string
	methodGoLiteral int // method literals inside method.go (must be the six values)
}

// scanMethods type-checks the given files (name -> source) as one package and reports every way
// to make, change or name a method outside method.go. It works on types, not text, so elided
// literals ([]method{{...}}), aliases and constant folding ("tools/" + "call") are all seen.
// Limit: a string built at run time is invisible here; the recorder in TestMain covers that.
func scanMethods(t *testing.T, src map[string]string) scanResult {
	t.Helper()
	fset := srcFset
	var files []*ast.File
	names := map[*ast.File]string{}
	for name, s := range src {
		f, err := parser.ParseFile(fset, name, s, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		names[f] = name
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	// Import errors are tolerated: only local types and constants matter to the scan.
	conf := types.Config{Importer: srcImporter, Error: func(error) {}}
	pkg, _ := conf.Check("mcpclient", fset, files, info)
	tn, _ := pkg.Scope().Lookup("method").(*types.TypeName)
	if tn == nil {
		t.Fatal("type method not found")
	}
	methodT := tn.Type()
	isMethod := func(tp types.Type) bool {
		if p, ok := tp.(*types.Pointer); ok {
			tp = p.Elem()
		}
		return types.Identical(tp, methodT)
	}
	exprIsMethod := func(e ast.Expr) bool { tv, ok := info.Types[e]; return ok && isMethod(tv.Type) }
	isMethodVar := func(id *ast.Ident) bool {
		o, ok := info.Uses[id].(*types.Var)
		return ok && o.Parent() == pkg.Scope() && isMethod(o.Type())
	}

	var res scanResult
	flag := func(pos token.Pos, format string, a ...any) {
		res.findings = append(res.findings, fset.Position(pos).String()+": "+fmt.Sprintf(format, a...))
	}
	checkLHS := func(e ast.Expr) {
		switch x := ast.Unparen(e).(type) {
		case *ast.SelectorExpr:
			if x.Sel.Name == "name" && exprIsMethod(x.X) {
				flag(x.Pos(), "writes the name field of a method")
			}
		case *ast.Ident:
			if isMethodVar(x) {
				flag(x.Pos(), "reassigns a method variable")
			}
		}
	}
	for _, f := range files {
		file := names[f]
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if exprIsMethod(x) {
					if file == "method.go" {
						res.methodGoLiteral++
					} else {
						flag(x.Pos(), "builds a method literal outside method.go")
					}
				}
			case *ast.AssignStmt:
				for _, l := range x.Lhs {
					checkLHS(l)
				}
			case *ast.IncDecStmt:
				checkLHS(x.X)
			case *ast.UnaryExpr:
				if id, ok := ast.Unparen(x.X).(*ast.Ident); ok && x.Op == token.AND && isMethodVar(id) {
					flag(x.Pos(), "takes the address of a method variable")
				}
			case *ast.ValueSpec:
				if file != "method.go" && x.Type != nil && exprIsMethod(x.Type) {
					flag(x.Pos(), "declares a zero-value method")
				}
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 && exprIsMethod(x.Args[0]) {
					flag(x.Pos(), "calls new(method)")
				}
			case ast.Expr:
				if tv, ok := info.Types[x]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
					s := constant.StringVal(tv.Value)
					for _, bad := range forbiddenWire {
						if strings.Contains(s, bad) {
							flag(x.Pos(), "constant string contains %q", bad)
						}
					}
				}
			}
			return true
		})
	}
	return res
}

func packageSources(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	src := map[string]string{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: globbed package files
		if err != nil {
			t.Fatal(err)
		}
		src[p] = string(b)
	}
	if _, ok := src["method.go"]; !ok {
		t.Fatal("method.go not found")
	}
	return src
}

// A caller must not be able to build, change or name a method outside method.go, and no
// constant string in the package may name a call that runs server code.
func TestPackageHasOnlySixMethodsAndNoForbiddenStrings(t *testing.T) {
	res := scanMethods(t, packageSources(t))
	for _, f := range res.findings {
		t.Error(f)
	}
	if res.methodGoLiteral != 6 {
		t.Errorf("method.go has %d method literals, want exactly 6", res.methodGoLiteral)
	}
}

// The scan itself is tested: each bypass below must be flagged, the clean snippet must not.
func TestScanFlagsBypasses(t *testing.T) {
	methodGo := packageSources(t)["method.go"]
	cases := map[string]string{
		"literal":          `var x = method{"tools/call"}`,
		"slice elided":     `var x = []method{{"a"}}`,
		"map elided":       `var x = map[string]method{"a": {"b"}}`,
		"pointer slice":    `var x = &[]method{{"a"}}`,
		"alias":            `type m = method; var x = m{"a"}`,
		"field write":      `func f() { methodToolsList.name = "x" }`,
		"copy field write": `func f() { m := methodToolsList; m.name = "x"; _ = m }`,
		"var reassign":     `func f() { methodToolsList = methodDiscover }`,
		"address":          `func f() { p := &methodToolsList; _ = p }`,
		"zero value":       `var x method`,
		"new":              `func f() { _ = new(method) }`,
		"concat":           `var x = "tools/" + "call"`,
		"const split":      "const a = \"resources/\"\nconst b = \"read\"\nvar x = a + b",
		"plain":            `var x = "prompts/get"`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			res := scanMethods(t, map[string]string{"method.go": methodGo, "bypass.go": "package mcpclient\n" + body})
			if len(res.findings) == 0 {
				t.Errorf("not flagged: %s", body)
			}
		})
	}
	t.Run("clean", func(t *testing.T) {
		body := "package mcpclient\nfunc f(m method) string { return m.name + \"tools/list\" }\nvar x = methodToolsList"
		res := scanMethods(t, map[string]string{"method.go": methodGo, "ok.go": body})
		if len(res.findings) != 0 || res.methodGoLiteral != 6 {
			t.Errorf("clean snippet: %v, %d literals", res.findings, res.methodGoLiteral)
		}
	})
}

func TestMethodNames(t *testing.T) {
	want := map[method]string{
		methodDiscover:      "server/discover",
		methodInitialize:    "initialize",
		methodToolsList:     "tools/list",
		methodPromptsList:   "prompts/list",
		methodResourcesList: "resources/list",
		methodTemplatesList: "resources/templates/list",
	}
	for m, name := range want {
		if m.name != name {
			t.Errorf("method = %q, want %q", m.name, name)
		}
	}
	if notificationInitialized != "notifications/initialized" {
		t.Errorf("notification = %q", notificationInitialized)
	}
}

// typeCheck type-checks the package's non-test files and returns the package scope.
func typeCheck(t *testing.T, src map[string]string) *types.Scope {
	t.Helper()
	fset := srcFset
	var files []*ast.File
	for name, s := range src {
		f, err := parser.ParseFile(fset, name, s, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	conf := types.Config{Importer: srcImporter, Error: func(error) {}}
	pkg, _ := conf.Check("mcpclient", fset, files, nil)
	return pkg.Scope()
}

// outboundProblems reports how the outbound message types could carry a method that is not
// one of the six: the send path must accept exactly request, initializedNotification and reply;
// request's method field must have type method; no other outbound struct may hold a method.
func outboundProblems(t *testing.T, src map[string]string) []string {
	t.Helper()
	scope := typeCheck(t, src)
	var bad []string
	tn, _ := scope.Lookup("outbound").(*types.TypeName)
	if tn == nil {
		return []string{"type outbound not found"}
	}
	iface, ok := tn.Type().Underlying().(*types.Interface)
	if !ok || iface.NumEmbeddeds() != 1 {
		return []string{"outbound must be one union of types"}
	}
	union, ok := iface.EmbeddedType(0).(*types.Union)
	if !ok {
		return []string{"outbound must be a union of types"}
	}
	var names []string
	for i := range union.Len() {
		term := union.Term(i)
		named, ok := term.Type().(*types.Named)
		if term.Tilde() || !ok {
			bad = append(bad, "outbound term "+term.String()+" is not a plain named type")
			continue
		}
		names = append(names, named.Obj().Name())
		st, ok := named.Underlying().(*types.Struct)
		if !ok {
			bad = append(bad, named.Obj().Name()+" is not a struct")
			continue
		}
		for j := range st.NumFields() {
			f := st.Field(j)
			tag := reflectTag(st.Tag(j))
			if !strings.EqualFold(f.Name(), "method") && tag != "method" {
				continue
			}
			if named.Obj().Name() != "request" || f.Type() != scope.Lookup("method").Type() {
				bad = append(bad, named.Obj().Name()+"."+f.Name()+" carries a method of type "+f.Type().String())
			}
		}
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "initializedNotification,reply,request" {
		bad = append(bad, "outbound = "+got+", want initializedNotification,reply,request")
	}
	return bad
}

// reflectTag returns the json name in a struct tag.
func reflectTag(tag string) string {
	name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
	return name
}

// The send path takes only the three outbound types (a compile error otherwise), and only a
// request carries a method, typed method: no package code can write another method string.
func TestOutboundTypesCarryOnlyMethodValues(t *testing.T) {
	for _, p := range outboundProblems(t, packageSources(t)) {
		t.Error(p)
	}
}

// The outbound check itself is tested: each widening below must be reported.
func TestOutboundCheckFlagsWidening(t *testing.T) {
	src := packageSources(t)
	cases := map[string][2]string{
		"string method": {"type request struct", "type request struct{ Method string `json:\"method\"` }\ntype requestOld struct"},
		"extra type":    {"request | initializedNotification | reply", "request | initializedNotification | reply | message"},
		"tagged field":  {"type reply struct {", "type reply struct {\n\tVerb string `json:\"method\"`"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			mod := map[string]string{}
			found := false
			for f, s := range src {
				if strings.Contains(s, c[0]) {
					s, found = strings.Replace(s, c[0], c[1], 1), true
				}
				mod[f] = s
			}
			if !found {
				t.Fatalf("anchor %q not in the package", c[0])
			}
			if len(outboundProblems(t, mod)) == 0 {
				t.Errorf("not flagged: %s", name)
			}
		})
	}
}
