package archive_test

import (
	"bytes"
	"testing"
	"testing/fstest"
	"time"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

const manifestName = "rattlery.json"

func mapFile(data []byte) *fstest.MapFile {
	return &fstest.MapFile{Data: data, Mode: 0, ModTime: time.Time{}, Sys: nil}
}

func packed(tb testing.TB, files fstest.MapFS) []byte {
	tb.Helper()

	var buf bytes.Buffer

	err := archive.Write(&buf, files)
	if err != nil {
		tb.Fatal(err)
	}

	return buf.Bytes()
}

func TestSourceHashLeavesManifestOut(t *testing.T) {
	t.Parallel()

	src := fstest.MapFS{
		"a.txt":     mapFile([]byte("alpha")),
		"lib/b.txt": mapFile(bytes.Repeat([]byte("b"), 700)),
	}
	withManifest := fstest.MapFS{
		"a.txt":      src["a.txt"],
		"lib/b.txt":  src["lib/b.txt"],
		manifestName: mapFile([]byte("{}")),
	}
	bare := packed(t, src)

	got, err := archive.SourceHash(packed(t, withManifest))
	if err != nil {
		t.Fatal(err)
	}

	if want := manifest.Hash(bare); got.Hash != want {
		t.Errorf("hash %s, want %s", got.Hash, want)
	}

	if got.Size != int64(len(bare)) {
		t.Errorf("size %d, want %d", got.Size, len(bare))
	}
}

func TestSourceHashIgnoresManifestContent(t *testing.T) {
	t.Parallel()

	one := fstest.MapFS{"a": mapFile([]byte("x")), manifestName: mapFile([]byte("1"))}
	two := fstest.MapFS{
		"a":          mapFile([]byte("x")),
		manifestName: mapFile(bytes.Repeat([]byte("2"), 900)),
	}

	one1, errOne := archive.SourceHash(packed(t, one))
	two1, errTwo := archive.SourceHash(packed(t, two))

	if errOne != nil || errTwo != nil || one1 != two1 {
		t.Errorf("%v %v %v %v", errOne, errTwo, one1, two1)
	}
}

func TestSourceHashSeesSourceChange(t *testing.T) {
	t.Parallel()

	one := fstest.MapFS{"a": mapFile([]byte("x")), manifestName: mapFile([]byte("1"))}
	two := fstest.MapFS{"a": mapFile([]byte("y")), manifestName: mapFile([]byte("1"))}

	one1, errOne := archive.SourceHash(packed(t, one))
	two1, errTwo := archive.SourceHash(packed(t, two))

	if errOne != nil || errTwo != nil || one1 == two1 {
		t.Error("different source gave one hash")
	}
}

func TestSourceHashOfOnlyManifestIsEmptyArchive(t *testing.T) {
	t.Parallel()

	got, err := archive.SourceHash(packed(t, fstest.MapFS{manifestName: mapFile([]byte("{}"))}))
	if err != nil || got.Size != 1024 || got.Hash != manifest.Hash(make([]byte, 1024)) {
		t.Errorf("%v %v", err, got)
	}
}

func TestSourceHashRefusesBadArchive(t *testing.T) {
	t.Parallel()

	_, err := archive.SourceHash([]byte("not a tar"))
	if !codeIs(err, badSize) {
		t.Errorf("got %v", err)
	}
}

func TestSourceHashIgnoresExecutableBit(t *testing.T) {
	t.Parallel()

	plain := fstest.MapFS{"a": mapFile([]byte("x")), manifestName: mapFile([]byte("1"))}
	exec := fstest.MapFS{"a": mapFile([]byte("x")), manifestName: mapFile([]byte("1"))}
	exec["a"].Mode = 0o755

	onePlain, errPlain := archive.SourceHash(packed(t, plain))
	oneExec, errExec := archive.SourceHash(packed(t, exec))

	if errPlain != nil || errExec != nil || onePlain != oneExec {
		t.Errorf("%v %v %v %v", errPlain, errExec, onePlain, oneExec)
	}
}
