package manifest_test

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/manifest"
)

func FuzzParse(f *testing.F) {
	for _, dir := range []string{"valid", "refuse"} {
		for _, name := range files(f, dir) {
			f.Add([]byte(readFile(f, dir+"/"+name+".json")))
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, code := manifest.Parse(data)
		if code != "" {
			var none manifest.Manifest

			if !reflect.DeepEqual(got, none) {
				t.Fatalf("refusal %s returned a manifest", code)
			}

			return
		}

		validated := manifest.Validate(got)
		if validated != "" {
			t.Fatalf("Validate gives %s for an accepted manifest", validated)
		}

		out, err := manifest.Encode(got)
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("round trip gave %q, %v for %q", out, err, data)
		}
	})
}

func FuzzLicence(f *testing.F) {
	ids := licenceIDs(f)

	for _, row := range tsv(f, "licence.tsv", 3) {
		f.Add(row[0])
	}

	for i := range len(ids) - 1 {
		f.Add(ids[i] + "\n" + ids[i+1])
		f.Add(ids[i] + "\n" + ids[i+1] + " OR " + ids[i])
	}

	f.Fuzz(func(t *testing.T, text string) {
		base, code := manifest.Parse([]byte(minimalText(t)))
		if code != "" {
			t.Fatal(code)
		}

		base.License = text

		got := manifest.Validate(base)
		if got != "" && got != manifest.CodeLicense {
			t.Fatalf("%q gave %s", text, got)
		}

		if got == "" && !acceptedByList(text, ids) {
			t.Fatalf("%q was accepted", text)
		}

		if got == "" {
			encodesText(t, &base, text)
		}
	})
}

func encodesText(t *testing.T, base *manifest.Manifest, text string) {
	t.Helper()

	out, err := manifest.Encode(*base)
	if err != nil || !slices.Contains(strings.Split(string(out), `"`), text) {
		t.Fatalf("%q did not encode: %v", text, err)
	}
}

func acceptedByList(text string, ids []string) bool {
	sep := " OR "
	if !strings.Contains(text, sep) {
		sep = " AND "
	}

	for part := range strings.SplitSeq(text, sep) {
		if !slices.Contains(ids, part) {
			return false
		}
	}

	return true
}
