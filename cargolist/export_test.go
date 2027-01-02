package cargolist

import (
	"bytes"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

func SignedArchive(
	t *testing.T, name, version, description string, deps []manifest.Dep, files map[string]string,
) []byte {
	t.Helper()

	zeros := "sha256:" + strings.Repeat("0", 64)
	man := manifest.Manifest{
		Name: name, Version: version, Description: description, License: "Apache-2.0",
		Toolchain: zeros, CacheKey: "", Deps: deps,
		Files: []manifest.File{{Role: "source", Hash: zeros, Size: 1}}, Keywords: []string{"x"},
	}

	key, code := manifest.CacheKey(man)
	if code != "" {
		t.Fatal(code)
	}

	man.CacheKey = key

	text, err := manifest.Encode(man)
	if err != nil {
		t.Fatal(err)
	}

	all := fstest.MapFS{"rattlery.json": {Data: text, Mode: 0o600, ModTime: time.Time{}, Sys: nil}}
	for file, data := range files {
		all[file] = &fstest.MapFile{Data: []byte(data), Mode: 0o600, ModTime: time.Time{}, Sys: nil}
	}

	var buf bytes.Buffer

	err = archive.Write(&buf, all)
	if err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}
