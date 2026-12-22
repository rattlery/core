package claims_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/manifest"
)

func TestCompilerHashFindsTheToolchain(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "work")
	tool := filepath.Join(base, "tool")
	binary := []byte("the compiler")

	for _, dir := range []string{root, filepath.Join(tool, "build")} {
		err := os.MkdirAll(dir, 0o750)
		if err != nil {
			t.Fatal(err)
		}
	}

	err := os.WriteFile(filepath.Join(tool, "build", "rattle"), binary, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	for name, path := range map[string]string{
		"absolute": filepath.ToSlash(tool),
		"relative": "../tool",
	} {
		text := fmt.Sprintf("local_path_override(module_name = \"rattle\", path = %q)\n", path)

		err = os.WriteFile(filepath.Join(root, "MODULE.bazel"), []byte(text), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		got, err := claims.CompilerHash(root)
		if err != nil || got != manifest.Hash(binary) {
			t.Errorf("%s path: got %q, %v", name, got, err)
		}
	}
}
