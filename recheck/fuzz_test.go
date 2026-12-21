package recheck_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/recheck"
)

func FuzzParseVerdict(f *testing.F) {
	for _, row := range vectors(f) {
		f.Add([]byte(row[1]))
	}

	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte(`{"kind":"recheck"}`))

	f.Fuzz(func(t *testing.T, line []byte) {
		verdict, err := recheck.ParseVerdict(line)
		if err != nil {
			return
		}

		again, err := verdict.Encode()
		if err != nil || !bytes.Equal(again, line) {
			t.Fatalf("accepted %q but encodes to %q (%v)", line, again, err)
		}
	})
}

const maxFuzzUnpack = 1 << 13

func FuzzUnpack(f *testing.F) {
	f.Add(packageTar(f, map[string]string{"a/b.txt": greeting}))
	f.Add(packageTar(f, map[string]string{"MODULE.bazel": "x"}))
	f.Add(packageTar(f, map[string]string{}))
	f.Add(escapingTar(f))
	f.Add(make([]byte, 1024))
	f.Add([]byte("short"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFuzzUnpack {
			return
		}

		root := t.TempDir()
		dir := filepath.Join(root, "sub", "pkg")

		err := os.Mkdir(filepath.Join(root, "sub"), 0o750)
		if err != nil {
			t.Fatal(err)
		}

		err = recheck.Unpack(data, manifest.Hash(data), dir)
		if err != nil {
			return
		}

		_, statErr := os.Stat(filepath.Join(root, "sub", "pkg"))
		if statErr != nil {
			t.Fatal(statErr)
		}

		entries, err := os.ReadDir(filepath.Join(root, "sub"))
		if err != nil || len(entries) != 1 {
			t.Fatalf("unpack wrote outside its folder: %v %v", entries, err)
		}
	})
}
