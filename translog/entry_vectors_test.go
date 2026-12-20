package translog_test

import (
	"bytes"
	"errors"
	"path"
	"strings"
	"testing"

	"github.com/rattlery/core/translog"
)

const yes = "yes"

func wantCode(tb testing.TB, label string, err error, want string) {
	tb.Helper()

	if want == okWant {
		if err != nil {
			tb.Errorf("%s: %v, want ok", label, err)
		}

		return
	}

	var code translog.Code

	if !errors.As(err, &code) || string(code) != want {
		tb.Errorf("%s: %v, want %s", label, err, want)
	}
}

func TestEntryFilesRoundTrip(t *testing.T) {
	t.Parallel()

	for _, kind := range kinds() {
		for _, name := range []string{"entry/" + kind + ".json", "entry/" + kind + ".largest.json"} {
			raw := []byte(read(t, name))

			entry, err := translog.ParseEntry(raw)
			if err != nil {
				t.Errorf("%s: %v", name, err)

				continue
			}

			if !bytes.Equal(entry.Encode(), raw) {
				t.Errorf("%s: Encode differs", name)
			}

			if entry.XKind() != kind {
				t.Errorf("%s: kind %s", name, entry.XKind())
			}
		}
	}
}

func TestEntryRefusals(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "entry/refuse.tsv").rows {
		_, err := translog.ParseEntry([]byte(row[1]))
		wantCode(t, row[0], err, "bad_entry")
	}
}

func TestClasses(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "class.tsv").rows {
		entry, err := translog.ParseEntry([]byte(row[1]))
		if err != nil {
			t.Errorf("%s: %v", row[1], err)

			continue
		}

		if string(entry.Class()) != row[0] {
			t.Errorf("%s: class %s, want %s", row[1], entry.Class(), row[0])
		}
	}
}

func TestCarryable(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "carry.tsv").rows {
		entry, err := translog.ParseEntry([]byte(row[1]))
		if err != nil {
			t.Errorf("%s: %v", row[1], err)

			continue
		}

		if entry.Carryable() != (row[0] == yes) {
			t.Errorf("%s: carryable %v, want %s", row[1], entry.Carryable(), row[0])
		}
	}
}

func TestByForms(t *testing.T) {
	t.Parallel()

	base, err := translog.ParseEntry([]byte(read(t, "entry/order.json")))
	if err != nil {
		t.Fatal(err)
	}

	for _, row := range table(t, "by.tsv").rows {
		entry := base
		entry = entry.XWithBy(row[1])

		_, err = translog.ParseEntry(
			entry.Encode(),
		)
		if err != nil {
			t.Errorf("%s: %v", row[0], err)
		}
	}
}

func TestEntryHashes(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "entryhash.tsv").rows {
		entry, err := translog.ParseEntry([]byte(row[0]))
		if err != nil {
			t.Fatal(err)
		}

		if entry.Hash() != row[1] {
			t.Errorf("hash %s, want %s", entry.Hash(), row[1])
		}
	}
}

func TestChains(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"owner":         "owner/acme",
		"publish":       "owner/acme",
		kindReleaseText: "product/rtly",
		"order":         "",
		kindSealText:    "",
	}

	for kind, want := range cases {
		entry, err := translog.ParseEntry([]byte(read(t, path.Join("entry", kind+".json"))))
		if err != nil {
			t.Fatal(err)
		}

		if got := entry.Chain(); got != want {
			t.Errorf("%s: chain %q, want %q", kind, got, want)
		}
	}

	if strings.Contains(read(t, "by.tsv"), "\r") {
		t.Fatal("carriage return")
	}
}
