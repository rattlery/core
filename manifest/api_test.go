package manifest_test

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/manifest"
)

func minimalText(tb testing.TB) string {
	tb.Helper()

	return readFile(tb, "valid/minimal.json")
}

func TestAPIValid(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "valid.tsv", 2) {
		raw := []byte(readFile(t, "valid/"+row[0]+".json"))

		got, code := manifest.Parse(raw)
		if code != "" {
			t.Errorf("%s: Parse gives %s", row[0], code)

			continue
		}

		validated := manifest.Validate(got)
		if validated != "" {
			t.Errorf("%s: Validate gives %s", row[0], validated)
		}

		out, err := manifest.Encode(got)
		if err != nil || !bytes.Equal(out, raw) {
			t.Errorf("%s: Encode gives %q, %v", row[0], out, err)
		}

		key, keyCode := manifest.CacheKey(got)
		if keyCode != "" || key != got.CacheKey {
			t.Errorf("%s: CacheKey gives %s, %s", row[0], key, keyCode)
		}
	}
}

func TestAPIRefuse(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "refuse.tsv", 4) {
		got, code := manifest.Parse([]byte(readFile(t, "refuse/"+row[0]+".json")))

		var none manifest.Manifest

		if string(code) != row[1] || !reflect.DeepEqual(got, none) {
			t.Errorf("%s: want %s, got %s", row[0], row[1], code)
		}
	}
}

func TestAPIOrder(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "order.tsv", 3) {
		want, err := strconv.Atoi(row[2])
		if err != nil {
			t.Fatal(err)
		}

		if got := manifest.CompareVersions(row[0], row[1]); got != want {
			t.Errorf("%s %s: want %d, got %d", row[0], row[1], want, got)
		}
	}
}

func TestAPINames(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "names.tsv", 5) {
		owner, name, err := manifest.ParseName(row[0])
		if (err == nil) != (row[1] == "ok") {
			t.Errorf("%q: want %s, got %v", row[0], row[1], err)

			continue
		}

		if err == nil && (owner != row[2] || name != row[3]) {
			t.Errorf("%q: got %q and %q", row[0], owner, name)
		}
	}
}

func TestAPISkeleton(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "skeleton.tsv", 2) {
		if got := manifest.Skeleton(row[0]); got != row[1] {
			t.Errorf("%q: want %q, got %q", row[0], row[1], got)
		}
	}
}

func TestAPIHash(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "hash.tsv", 4) {
		if row[0] == "hash" {
			input, err := hex.DecodeString(strings.TrimPrefix(row[1], "-"))
			if err != nil {
				t.Fatal(err)
			}

			if got := manifest.Hash(input); got != row[2] {
				t.Errorf("%s: got %s", row[3], got)
			}

			continue
		}

		_, err := manifest.ParseHash(row[1])
		if (err == nil) != (row[2] == "ok") {
			t.Errorf("%s: %q gives %v", row[3], row[1], err)
		}
	}
}

func replaceField(tb testing.TB, field, value string) []byte {
	tb.Helper()

	raw := minimalText(tb)

	_, rest, ok := strings.Cut(raw, `"`+field+`":"`)
	if !ok {
		tb.Fatalf("no field %s", field)
	}

	old, _, _ := strings.Cut(rest, `"`)

	return []byte(strings.Replace(raw, `"`+field+`":"`+old+`"`, `"`+field+`":"`+value+`"`, 1))
}

func TestAPIField(t *testing.T) {
	t.Parallel()

	for _, tcase := range []struct{ file, field, bad string }{
		{"licence.tsv", "license", string(manifest.CodeLicense)},
		{"version.tsv", "version", "VERSION"},
	} {
		for _, row := range tsv(t, tcase.file, 3) {
			_, code := manifest.Parse(replaceField(t, tcase.field, row[0]))
			if row[1] == "ok" && code != "" || row[1] != "ok" && string(code) != tcase.bad {
				t.Errorf("%s %q: %s", tcase.field, row[0], code)
			}
		}
	}
}

func parseDeps(value string) []manifest.Dep {
	if value == "-" || value == "" {
		return nil
	}

	var deps []manifest.Dep

	for dep := range strings.SplitSeq(value, ",") {
		parts := strings.Fields(dep)
		deps = append(deps, manifest.Dep{Name: parts[0], Version: parts[1], Manifest: parts[2]})
	}

	return deps
}

func applyEdits(tb testing.TB, base *manifest.Manifest, edits string) {
	tb.Helper()

	if edits == "-" {
		return
	}

	for edit := range strings.SplitSeq(edits, ";") {
		field, value, _ := strings.Cut(edit, "=")

		target := map[string]*string{
			"Ck": &base.CacheKey, "Description": &base.Description,
			"Version": &base.Version, "Toolchain": &base.Toolchain,
		}[field]

		switch {
		case target != nil:
			*target = value
		case field == "Deps":
			base.Deps = parseDeps(value)
		case field == "Keywords":
			base.Keywords = strings.Split(value, ",")
		default:
			tb.Fatalf("unknown edit %q", edit)
		}
	}
}

func none(text string) string {
	if text == "-" {
		return ""
	}

	return text
}

func TestAPIValidate(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "validate.tsv", 6) {
		var base manifest.Manifest

		if row[1] != "-" {
			var code manifest.Code

			base, code = manifest.Parse([]byte(readFile(t, "valid/"+row[1]+".json")))
			if code != "" {
				t.Fatalf("%s: %s", row[0], code)
			}
		}

		applyEdits(t, &base, row[2])
		checkBuilt(t, row, &base)
	}
}

func checkBuilt(tb testing.TB, row []string, built *manifest.Manifest) {
	tb.Helper()

	wantKey, wantCache, wantValidate := none(row[3]), none(row[4]), none(row[5])

	key, code := manifest.CacheKey(*built)
	if key != wantKey || string(code) != wantCache {
		tb.Errorf("%s: CacheKey gives %q, %q", row[0], key, code)
	}

	validated := manifest.Validate(*built)
	if string(validated) != wantValidate {
		tb.Errorf("%s: Validate gives %q", row[0], validated)
	}

	out, err := manifest.Encode(*built)
	if (err == nil) != (wantValidate == "") || (out == nil) != (wantValidate != "") ||
		err != nil && err.Error() != wantValidate {
		tb.Errorf("%s: Encode gives %q, %v", row[0], out, err)
	}
}

func TestAPIEncodeNilDeps(t *testing.T) {
	t.Parallel()

	got, code := manifest.Parse([]byte(minimalText(t)))
	if code != "" {
		t.Fatal(code)
	}

	got.Deps = nil

	out, err := manifest.Encode(got)
	if err != nil || string(out) != minimalText(t) {
		t.Errorf("Encode gives %q, %v", out, err)
	}
}

func TestLicenceVectors(t *testing.T) {
	t.Parallel()

	licenceIDs(t)

	for _, row := range tsv(t, "licence.tsv", 3) {
		if row[1] != "ok" && row[1] != refuseText {
			t.Errorf("bad line %q", row)
		}

		base, code := manifest.Parse([]byte(minimalText(t)))
		if code != "" {
			t.Fatal(code)
		}

		base.License = row[0]

		if (row[1] == "ok") != (manifest.Validate(base) == "") {
			t.Errorf("%q does not fit %s", row[0], row[1])
		}
	}
}

func TestAPICodes(t *testing.T) {
	t.Parallel()

	want := []manifest.Code{
		manifest.CodeManifestSize, manifest.CodeNotCanonical, manifest.CodeNotObject,
		manifest.CodeFormat, manifest.CodeUnknownField, manifest.CodeMissingField,
		manifest.CodeCacheKey, manifest.CodeDeps, manifest.CodeDescription,
		manifest.CodeFiles, manifest.CodeKeywords, manifest.CodeLicense, manifest.CodeName,
		manifest.CodeToolchain, manifest.CodeVersion,
	}

	got := manifest.Codes()
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}

	got[0] = "CHANGED"

	if !slices.Equal(manifest.Codes(), want) {
		t.Error("Codes shares its slice between calls")
	}
}
