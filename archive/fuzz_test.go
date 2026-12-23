package archive_test

import (
	"bytes"
	"errors"
	"math"
	"path/filepath"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"time"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

const maxFuzzExtract = 1 << 13

func seedArchives(f *testing.F, limit int) {
	f.Helper()

	for _, row := range tsv(f, "valid.tsv", 6) {
		raw := []byte(readFile(f, "valid/"+row[0]+".tar"))
		if len(raw) <= limit {
			f.Add(raw, int16(0))
		}
	}

	for _, row := range tsv(f, "fuzz.tsv", 3) {
		raw := []byte(readFile(f, "fuzz/"+row[0]+".tar"))
		if len(raw) > limit {
			continue
		}

		delta := statedSize(f, row[1], len(raw)) - int64(len(raw))
		if delta >= math.MinInt16 && delta <= math.MaxInt16 {
			f.Add(raw, int16(delta))
		}
	}
}

func FuzzValidate(f *testing.F) {
	seedArchives(f, math.MaxInt)

	f.Fuzz(func(t *testing.T, data []byte, delta int16) {
		size := int64(len(data)) + int64(delta)

		hash, stats, err := archive.Validate(bytes.NewReader(data), size)
		if err != nil {
			if !isCode(err) || hash != "" || !noStats(stats) {
				t.Fatalf("refusal gave %q %+v %v", hash, stats, err)
			}

			return
		}

		if size != int64(len(data)) || hash != manifest.Hash(data) {
			t.Fatalf("accepted %d bytes as %d with hash %s", len(data), size, hash)
		}

		var out bytes.Buffer

		err = archive.Write(&out, tarTree(t, data))
		if err != nil || !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("Write gives %v and other bytes for an accepted archive", err)
		}
	})
}

func FuzzSourceHash(f *testing.F) {
	seedArchives(f, math.MaxInt)
	f.Add(packed(f, fstest.MapFS{
		manifestName: mapFile([]byte("{}")),
		"run.sh":     {Data: []byte("echo"), Mode: 0o755, ModTime: time.Time{}, Sys: nil},
	}), int16(0))
	f.Add(packed(f, fstest.MapFS{manifestName + "/a": mapFile(nil)}), int16(0))

	f.Fuzz(func(t *testing.T, data []byte, delta int16) {
		want, wantErr := archive.SliceSourceHash(data)

		got, err := archive.SourceHash(data)
		if got != want || !errors.Is(err, wantErr) {
			t.Fatalf("SourceHash %+v %v, before %+v %v", got, err, want, wantErr)
		}

		size := int64(len(data)) + int64(delta)
		_, _, checked := archive.Validate(bytes.NewReader(data), size)

		got, err = archive.SourceHashFrom(iotest.HalfReader(bytes.NewReader(data)), size)
		if !errors.Is(err, checked) || delta == 0 && got != want {
			t.Fatalf("SourceHashFrom %+v %v, want %+v %v", got, err, want, checked)
		}
	})
}

func FuzzExtract(f *testing.F) {
	seedArchives(f, maxFuzzExtract)

	f.Fuzz(func(t *testing.T, data []byte, delta int16) {
		if len(data) > maxFuzzExtract {
			return
		}

		size := int64(len(data)) + int64(delta)
		dir := t.TempDir()
		into := filepath.Join(dir, "out")

		_, wantStats, verr := archive.Validate(bytes.NewReader(data), size)

		stats, err := archive.Extract(bytes.NewReader(data), size, manifest.Hash(data), into)
		if verr != nil {
			if !codeIs(err, string(codeOf(verr))) || !noStats(stats) || len(names(t, dir)) != 0 {
				t.Fatalf(
					"Validate gives %v, Extract %v %+v and %v",
					verr,
					err,
					stats,
					names(t, dir),
				)
			}

			return
		}

		if err != nil || stats != wantStats {
			t.Fatalf("Validate accepts, Extract gives %+v %v", stats, err)
		}

		checkTree(t, data, into, stats, err)

		_, err = archive.Extract(
			bytes.NewReader(data),
			size,
			manifest.Hash(append(data, 1)),
			filepath.Join(dir, "other"),
		)
		if !codeIs(err, "HASH_MISMATCH") || len(names(t, dir)) != 1 {
			t.Fatalf("a wrong hash gave %v and %v", err, names(t, dir))
		}
	})
}

func codeOf(err error) archive.Code {
	var c archive.Code

	_ = errors.As(err, &c)

	return c
}
