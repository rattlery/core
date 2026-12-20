package hybrid_test

import (
	"go/ast"
	"go/build"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const hybridPath = "github.com/rattlery/core/hybrid"

type guarded struct {
	fset  *token.FileSet
	info  *types.Info
	files []*ast.File
}

func isHybridType(typ types.Type, name string) bool {
	named, isNamed := typ.(*types.Named)

	return isNamed && named.Obj().Name() == name && named.Obj().Pkg() != nil &&
		named.Obj().Pkg().Path() == hybridPath
}

func isString(typ types.Type) bool {
	basic, isBasic := typ.Underlying().(*types.Basic)

	return isBasic && basic.Kind() == types.String
}

func isLookup(typ types.Type) bool {
	sig, isSig := typ.(*types.Signature)

	return isSig && sig.Params().Len() == 1 && isString(sig.Params().At(0).Type()) &&
		sig.Results().Len() == 2 && isHybridType(sig.Results().At(0).Type(), "PublicKey")
}

func rootIndex(sig *types.Signature) int {
	params := sig.Params()
	if params.Len() >= 2 && isString(params.At(1).Type()) {
		first := params.At(0).Type()
		if isHybridType(first, "Signer") || isHybridType(first, "PublicKey") || isLookup(first) {
			return 1
		}
	}

	if params.Len() == 2 && isString(params.At(0).Type()) &&
		params.At(1).Type().String() == "[64]byte" {
		return 0
	}

	return -1
}

func (g *guarded) calleeKey(call *ast.CallExpr) string {
	var ident *ast.Ident

	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		ident = fun.Sel
	case *ast.Ident:
		ident = fun
	default:
		return ""
	}

	callee, isFunc := g.info.Uses[ident].(*types.Func)
	if !isFunc {
		return ""
	}

	return callee.FullName()
}

func (g *guarded) contextIndex(call *ast.CallExpr, carriers map[string]int) int {
	sig, isSig := g.info.Types[call.Fun].Type.(*types.Signature)
	if !isSig {
		return -1
	}

	if index := rootIndex(sig); index >= 0 {
		return index
	}

	if index, found := carriers[g.calleeKey(call)]; found {
		return index
	}

	return -1
}

func (g *guarded) isKnown(arg ast.Expr, known []string) bool {
	value := g.info.Types[arg].Value

	return value != nil && value.Kind() == constant.String &&
		slices.Contains(known, constant.StringVal(value))
}

type carrier struct {
	key      string
	position int
}

func (g *guarded) carrierOf(decl ast.Decl, arg ast.Expr) (carrier, bool) {
	ident, isIdent := arg.(*ast.Ident)
	funcDecl, isFunc := decl.(*ast.FuncDecl)

	if !isIdent || !isFunc {
		return carrier{key: "", position: 0}, false
	}

	position := 0

	for _, field := range funcDecl.Type.Params.List {
		for _, name := range field.Names {
			if g.info.Defs[name] != nil && g.info.Defs[name] == g.info.Uses[ident] {
				owner, isOwner := g.info.Defs[funcDecl.Name].(*types.Func)

				return carrier{key: owner.FullName(), position: position}, isOwner
			}

			position++
		}
	}

	return carrier{key: "", position: 0}, false
}

func (g *guarded) scan(known []string, carriers map[string]int) ([]string, bool) {
	var found []string

	grew := false

	for _, file := range g.files {
		for _, decl := range file.Decls {
			ast.Inspect(decl, func(node ast.Node) bool {
				call, isCall := node.(*ast.CallExpr)
				if !isCall {
					return true
				}

				index := g.contextIndex(call, carriers)
				if index < 0 || index >= len(call.Args) || g.isKnown(call.Args[index], known) {
					return true
				}

				carried, passes := g.carrierOf(decl, call.Args[index])

				switch {
				case !passes:
					found = append(found, g.fset.Position(call.Args[index].Pos()).String())
				case !hasCarrier(carriers, carried.key):
					carriers[carried.key] = carried.position
					grew = true
				default:
				}

				return true
			})
		}
	}

	return found, grew
}

func hasCarrier(carriers map[string]int, key string) bool {
	_, found := carriers[key]

	return found
}

func parseFiles(t *testing.T, fset *token.FileSet, dir string, names []string) []*ast.File {
	t.Helper()

	files := make([]*ast.File, 0, len(names))

	for _, name := range names {
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Errorf("%v", err)

			continue
		}

		files = append(files, file)
	}

	return files
}

func check(t *testing.T, dir string, names []string) *guarded {
	t.Helper()

	if len(names) == 0 {
		return nil
	}

	fset := token.NewFileSet()
	files := parseFiles(t, fset, dir, names)

	if len(files) == 0 {
		return nil
	}

	info := &types.Info{ //nolint:exhaustruct_v5 // only these maps are read
		Types: map[ast.Expr]types.TypeAndValue{},
		Uses:  map[*ast.Ident]types.Object{},
		Defs:  map[*ast.Ident]types.Object{},
	}
	conf := types.Config{ //nolint:exhaustruct_v5 // the defaults hold for the rest
		Importer: importer.ForCompiler(fset, "source", nil),
		Error:    func(err error) { t.Errorf("type error: %v", err) },
	}

	_, err := conf.Check(
		files[0].Name.Name,
		fset,
		files,
		info,
	)
	if err != nil {
		t.Log("type errors were reported")
	}

	return &guarded{fset: fset, info: info, files: files}
}

func loadDir(t *testing.T, dir string) []*guarded {
	t.Helper()

	var loaded []*guarded

	seen := map[string]bool{}
	defaultOS := build.Default.GOOS

	t.Cleanup(func() { build.Default.GOOS = defaultOS })

	for _, goos := range []string{"linux", "windows", "darwin"} {
		build.Default.GOOS = goos

		pkg, err := build.Default.ImportDir(dir, 0)
		if err != nil {
			if _, none := err.(*build.NoGoError); !none { //nolint:errorlint // the type is the only signal
				t.Errorf("%s: %v", dir, err)
			}

			continue
		}

		names := slices.Concat(pkg.GoFiles, pkg.CgoFiles, pkg.TestGoFiles)
		xnames := pkg.XTestGoFiles

		key := strings.Join(names, ",") + "|" + strings.Join(xnames, ",")
		if seen[key] {
			continue
		}

		seen[key] = true

		loaded = append(loaded, check(t, dir, names), check(t, dir, xnames))
	}

	return slices.DeleteFunc(loaded, func(each *guarded) bool { return each == nil })
}

func contextViolations(t *testing.T, dirs []string) []string {
	t.Helper()

	var packages []*guarded

	for _, dir := range dirs {
		packages = slices.Concat(packages, loadDir(t, dir))
	}

	carriers := map[string]int{}

	for {
		var found []string

		grew := false

		for _, each := range packages {
			part, partGrew := each.scan(contexts(), carriers)
			found = slices.Concat(found, part)
			grew = grew || partGrew
		}

		if !grew {
			slices.Sort(found)

			return slices.Compact(found)
		}
	}
}

//nolint:paralleltest // it sets the global build context
func TestContextGuard(t *testing.T) {
	goroot, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}

	cgo := build.Default.CgoEnabled
	root := build.Default.GOROOT

	t.Cleanup(func() {
		build.Default.CgoEnabled = cgo
		build.Default.GOROOT = root
	})

	build.Default.GOROOT = strings.TrimSpace(string(goroot))
	build.Default.CgoEnabled = false

	t.Run("catches misuse", guardCatchesMisuse)
	t.Run("repo is clean", repoIsClean)
}

func guardCatchesMisuse(t *testing.T) {
	dir, err := filepath.Abs("testdata/guard")
	if err != nil {
		t.Fatal(err)
	}

	found := contextViolations(t, []string{dir})
	if len(found) != 9 {
		t.Errorf("want 9 violations, got %d: %v", len(found), found)
	}
}

func packageDirs(t *testing.T, root string) []string {
	t.Helper()

	var dirs []string

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}

		name := entry.Name()
		if name == "testdata" || name == "hybrid" ||
			(strings.HasPrefix(name, ".") && path != root) {
			return filepath.SkipDir
		}

		dirs = append(dirs, path)

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	return dirs
}

func repoIsClean(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	for _, found := range contextViolations(t, packageDirs(t, root)) {
		t.Errorf("%s: context is not a constant of the contract", found)
	}
}
