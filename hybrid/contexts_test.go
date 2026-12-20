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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const hybridPath = "github.com/rattlery/core/hybrid"

func calleeOf(info *types.Info, call *ast.CallExpr) *types.Func {
	var ident *ast.Ident

	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		ident = fun.Sel
	case *ast.Ident:
		ident = fun
	default:
		return nil
	}

	callee, isFunc := info.Uses[ident].(*types.Func)
	if !isFunc {
		return nil
	}

	return callee
}

func contextIndex(info *types.Info, call *ast.CallExpr) int {
	callee := calleeOf(info, call)
	if callee == nil || callee.Pkg() == nil {
		return -1
	}

	sig, isSig := callee.Type().(*types.Signature)
	if !isSig {
		return -1
	}

	switch {
	case isSignDigest(callee, sig):
		return 0
	case callee.Pkg().Path() == hybridPath && sig.Recv() == nil &&
		slices.Contains([]string{"Sign", "Seal", "Verify", "Open"}, callee.Name()):
		return 1
	default:
		return -1
	}
}

func isSignDigest(callee *types.Func, sig *types.Signature) bool {
	return callee.Name() == "SignDigest" && sig.Params().Len() == 2 &&
		sig.Params().At(1).Type().String() == "[64]byte"
}

func typeCheck(t *testing.T, fset *token.FileSet, dir string) (*types.Info, []*ast.File) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	var files []*ast.File

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		file, perr := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if perr != nil {
			t.Fatal(perr)
		}

		files = append(files, file)
	}

	if len(files) == 0 {
		return nil, nil
	}

	info := &types.Info{ //nolint:exhaustruct_v5 // only types and uses are read
		Types: map[ast.Expr]types.TypeAndValue{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	conf := types.Config{ //nolint:exhaustruct_v5 // the defaults hold for the rest
		Importer: importer.ForCompiler(fset, "source", nil),
	}

	_, err = conf.Check(files[0].Name.Name, fset, files, info)
	if err != nil {
		t.Fatal(err)
	}

	return info, files
}

func contextViolations(t *testing.T, dir string, known []string) []string {
	t.Helper()

	fset := token.NewFileSet()
	info, files := typeCheck(t, fset, dir)

	var found []string

	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			call, isCall := node.(*ast.CallExpr)
			if !isCall {
				return true
			}

			index := contextIndex(info, call)
			if index < 0 || index >= len(call.Args) {
				return true
			}

			value := info.Types[call.Args[index]].Value
			if value == nil || value.Kind() != constant.String ||
				!slices.Contains(known, constant.StringVal(value)) {
				found = append(found, fset.Position(call.Args[index].Pos()).String())
			}

			return true
		})
	}

	return found
}

//nolint:paralleltest // it sets the global build context
func TestContextGuard(t *testing.T) {
	goroot, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}

	build.Default.GOROOT = strings.TrimSpace(string(goroot))

	t.Run("catches misuse", guardCatchesMisuse)
	t.Run("repo is clean", repoIsClean)
}

func guardCatchesMisuse(t *testing.T) {
	dir, err := filepath.Abs("testdata/guard")
	if err != nil {
		t.Fatal(err)
	}

	found := contextViolations(t, dir, contexts())
	if len(found) != 5 {
		t.Errorf("want 5 violations, got %v", found)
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

	for _, dir := range packageDirs(t, root) {
		for _, found := range contextViolations(t, dir, contexts()) {
			t.Errorf("%s: context is not a constant of the contract", found)
		}
	}
}
