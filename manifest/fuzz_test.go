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
	f.Add([]byte(`{}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		got, code := manifest.Parse(data)
		if code != "" {
			var none manifest.Manifest

			if !reflect.DeepEqual(got, none) {
				t.Fatalf("refusal %s returned a manifest", code)
			}

			return
		}

		out, err := manifest.Encode(got)
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("round trip gave %q, %v for %q", out, err, data)
		}
	})
}

func FuzzLicence(f *testing.F) {
	f.Add("MIT")

	ids := licenceIDs(f)

	f.Fuzz(func(t *testing.T, text string) {
		base, code := manifest.Parse([]byte(minimalText(t)))
		if code != "" {
			t.Fatal(code)
		}

		base.License = text

		got := manifest.Validate(base)
		if got != "" && got != licenseCode {
			t.Fatalf("%q gave %s", text, got)
		}

		if (got == "") != licenceOK(text, ids) {
			t.Fatalf("%q gave %q", text, got)
		}

		if got != "" {
			return
		}

		out, err := manifest.Encode(base)
		if err != nil || !slices.Contains(strings.Split(string(out), `"`), text) {
			t.Fatalf("%q did not encode: %v", text, err)
		}
	})
}
