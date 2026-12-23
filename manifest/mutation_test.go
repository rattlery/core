package manifest_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/manifest"
)

const roleOutput = "output"

func baseManifest(tb testing.TB) manifest.Manifest {
	tb.Helper()

	man, code := manifest.Parse([]byte(minimalText(tb)))
	if code != "" {
		tb.Fatalf("minimal: %s", code)
	}

	man.Deps = slices.Clone(man.Deps)
	man.Files = slices.Clone(man.Files)

	return man
}

func depOf(name, version string) manifest.Dep {
	return manifest.Dep{Name: name, Version: version, Manifest: manifest.Hash([]byte(name))}
}

func expectCode(tb testing.TB, label string, man *manifest.Manifest, want manifest.Code) {
	tb.Helper()

	man.CacheKey = manifest.Hash([]byte("placeholder"))

	got := manifest.Validate(*man)
	if got != want {
		tb.Errorf("%s: Validate gives %q, want %q", label, got, want)
	}

	key, got := manifest.CacheKey(*man)
	if got != want || (want != "" && key != "") {
		tb.Errorf("%s: CacheKey gives %q and %q, want %q", label, key, got, want)
	}
}

func TestDescriptionEdges(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"a", "~", "a~b", " ", "a b"} {
		man := baseManifest(t)
		man.Description = text

		key, code := manifest.CacheKey(man)
		if code != "" {
			t.Errorf("%q: CacheKey gives %s", text, code)

			continue
		}

		man.CacheKey = key

		raw, err := manifest.Encode(man)
		if err != nil {
			t.Errorf("%q: Encode gives %v", text, err)

			continue
		}

		_, code = manifest.Parse(raw)
		if code != "" {
			t.Errorf("%q: Parse gives %s", text, code)
		}
	}

	for _, text := range []string{"", "\x7f", "a\"b", "a\\b", "\x1f"} {
		man := baseManifest(t)
		man.Description = text
		expectCode(t, fmt.Sprintf("%q", text), &man, manifest.CodeDescription)
	}
}

func TestKeywordEdges(t *testing.T) {
	t.Parallel()

	good := [][]string{
		nil,
		{},
		{"a"},
		{"a-b_9"},
		{"aaaaaaaaaaaaaaaaaaaa"},
		{"a", "b", "c", "d", "e"},
	}
	for _, words := range good {
		man := baseManifest(t)
		man.Keywords = words

		key, code := manifest.CacheKey(man)
		if code != "" {
			t.Errorf("%q: CacheKey gives %s", words, code)

			continue
		}

		if key != man.CacheKey {
			t.Errorf("%q: keywords changed the cache key", words)
		}

		raw, err := manifest.Encode(man)
		if err != nil {
			t.Errorf("%q: Encode gives %v", words, err)

			continue
		}

		back, code := manifest.Parse(raw)
		if code != "" || len(back.Keywords) != len(words) {
			t.Errorf("%q: Parse gives %q, %s", words, back.Keywords, code)
		}
	}

	bad := [][]string{
		{""},
		{"A"},
		{"1a"},
		{"-a"},
		{"_a"},
		{"a b"},
		{"a.b"},
		{"é"},
		{"aaaaaaaaaaaaaaaaaaaaa"},
		{"a", "a"},
		{"a", "b", "c", "d", "e", "f"},
	}
	for _, words := range bad {
		man := baseManifest(t)
		man.Keywords = words
		expectCode(t, fmt.Sprintf("%q", words), &man, manifest.CodeKeywords)
	}
}

func TestSizeBounds(t *testing.T) {
	t.Parallel()

	for _, size := range []int64{0, -1, 4294967297} {
		man := baseManifest(t)
		man.Files[len(man.Files)-1].Size = size
		expectCode(t, strconv.FormatInt(size, 10), &man, manifest.CodeFiles)
	}
}

func TestDepSingleFaults(t *testing.T) {
	t.Parallel()

	good := depOf("other/dep", "1.0.0")
	cases := map[string]manifest.Dep{
		"bad hash": {Name: good.Name, Version: good.Version, Manifest: "sha256:xyz"},
		"name":     {Name: "Other/dep", Version: good.Version, Manifest: good.Manifest},
		"version":  {Name: good.Name, Version: "1.0", Manifest: good.Manifest},
		"self":     depOf(baseManifest(t).Name, "1.0.0"),
	}

	for label, dep := range cases {
		man := baseManifest(t)
		man.Deps = []manifest.Dep{dep}
		expectCode(t, label, &man, manifest.CodeDeps)
	}

	man := baseManifest(t)
	man.Deps = []manifest.Dep{good}

	_, code := manifest.CacheKey(man)
	if code != "" {
		t.Errorf("good dep: %s", code)
	}
}

func TestFilesSingleFaults(t *testing.T) {
	t.Parallel()

	src := baseManifest(t).Files[len(baseManifest(t).Files)-1]
	hash := manifest.Hash([]byte("f"))
	output := manifest.File{Role: roleOutput, Hash: hash, Size: 1}
	proof := manifest.File{Role: "proof", Hash: hash, Size: 1}
	cases := map[string][]manifest.File{
		"empty":     {},
		"nil":       nil,
		"bad hash":  {{Role: roleOutput, Hash: "sha256:xyz", Size: 1}, src},
		"role":      {{Role: "bogus", Hash: hash, Size: 1}, src},
		"size":      {{Role: roleOutput, Hash: hash, Size: 0}, src},
		"repeat":    {output, output, src},
		"order":     {proof, output, src},
		"no source": {output, proof},
		"four":      {output, proof, src, src},
	}

	for label, files := range cases {
		man := baseManifest(t)
		man.Files = files
		expectCode(t, label, &man, manifest.CodeFiles)
	}
}

func TestRuleOrder(t *testing.T) {
	t.Parallel()

	breakers := []struct {
		edit func(*manifest.Manifest)
		code manifest.Code
	}{
		{
			func(m *manifest.Manifest) { m.Deps = []manifest.Dep{depOf("other/dep", "x")} },
			manifest.CodeDeps,
		},
		{func(m *manifest.Manifest) { m.Description = "" }, manifest.CodeDescription},
		{func(m *manifest.Manifest) { m.Files = nil }, manifest.CodeFiles},
		{func(m *manifest.Manifest) { m.Keywords = []string{"A"} }, manifest.CodeKeywords},
		{func(m *manifest.Manifest) { m.License = "nope" }, manifest.CodeLicense},
		{func(m *manifest.Manifest) { m.Name = "A/b" }, manifest.CodeName},
		{func(m *manifest.Manifest) { m.Toolchain = "x" }, manifest.CodeToolchain},
		{func(m *manifest.Manifest) { m.Version = "1" }, manifest.CodeVersion},
	}

	for first, early := range breakers {
		for _, late := range breakers[first+1:] {
			man := baseManifest(t)
			early.edit(&man)
			late.edit(&man)
			expectCode(t, string(early.code)+" before "+string(late.code), &man, early.code)
		}
	}

	man := baseManifest(t)
	breakers[0].edit(&man)
	man.CacheKey = "x"

	got := manifest.Validate(man)
	if got != manifest.CodeCacheKey {
		t.Errorf("shape of cache_key comes first: %q", got)
	}

	man.CacheKey = manifest.Hash([]byte("wrong"))

	got = manifest.Validate(man)
	if got != manifest.CodeDeps {
		t.Errorf("derived key comes last: %q", got)
	}
}

func TestLicenceSuffix(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]manifest.Code{
		"IT": manifest.CodeLicense, "MI": manifest.CodeLicense, "MIT": "",
		"MIT OR IT": manifest.CodeLicense, "mit": manifest.CodeLicense,
	} {
		man := baseManifest(t)
		man.License = text

		_, code := manifest.CacheKey(man)
		if code != want {
			t.Errorf("%q: %q, want %q", text, code, want)
		}
	}
}

func TestDeviceLookalikes(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"acme/com12": true, "acme/lpt23": true, "acme/com123": true, "com12/x": true,
		"acme/com1": false, "acme/lpt9": false, "com9/x": false, "acme/con": false,
		"acme/com0": true, "acme/com10": true,
	} {
		_, _, err := manifest.ParseName(text)
		if (err == nil) != want {
			t.Errorf("%q: error %v, want ok %v", text, err, want)
		}
	}
}

func TestHashLength(t *testing.T) {
	t.Parallel()

	for _, n := range []int{0, 62, 63, 65, 66, 128} {
		_, err := manifest.ParseHash("sha256:" + strings.Repeat("a", n))
		if err == nil {
			t.Errorf("%d digits: accepted", n)
		}
	}

	_, err := manifest.ParseHash("sha256:" + strings.Repeat("a", 64))
	if err != nil {
		t.Errorf("64 digits: %v", err)
	}
}

func numeric(text string) bool {
	return text != "" && strings.Trim(text, "0123456789") == ""
}

func refCompare(left, right string) int {
	left, right = withoutBuild(left), withoutBuild(right)
	leftCore, leftPre, _ := strings.Cut(left, "-")
	rightCore, rightPre, _ := strings.Cut(right, "-")

	got := refIdentifiers(strings.Split(leftCore, "."), strings.Split(rightCore, "."))
	if got != 0 {
		return got
	}

	switch {
	case leftPre == rightPre:
		return 0
	case leftPre == "":
		return 1
	case rightPre == "":
		return -1
	}

	return refIdentifiers(strings.Split(leftPre, "."), strings.Split(rightPre, "."))
}

func refIdentifiers(left, right []string) int {
	for i := range min(len(left), len(right)) {
		if got := refIdentifier(left[i], right[i]); got != 0 {
			return got
		}
	}

	return refSign(len(left) - len(right))
}

func refIdentifier(left, right string) int {
	switch {
	case numeric(left) && numeric(right):
		left, right = strings.TrimLeft(left, "0"), strings.TrimLeft(right, "0")
		if len(left) != len(right) {
			return refSign(len(left) - len(right))
		}

		return strings.Compare(left, right)
	case numeric(left):
		return -1
	case numeric(right):
		return 1
	}

	return strings.Compare(left, right)
}

func refSign(value int) int {
	switch {
	case value < 0:
		return -1
	case value > 0:
		return 1
	}

	return 0
}

func TestVersionOrderAgainstReference(t *testing.T) {
	t.Parallel()

	cores := []string{
		"0.0.0",
		"0.0.1",
		"0.1.0",
		"1.0.0",
		"1.2.3",
		"1.10.0",
		"2.0.0",
		"10.0.0",
		"2147483647.0.0",
	}
	pres := []string{
		"", "alpha", "alpha.1", "alpha.beta", "alpha.2", "alpha.10", "beta", "beta.2", "beta.11",
		"rc.1", "0", "1", "2", "11", "1.2", "1.a", "a-b", "A", "a", "0a", "alpha.1.2",
		"alpha+b", "rc.1+a.001",
	}

	all := make([]string, 0, len(cores)*len(pres))

	for _, core := range cores {
		for _, pre := range pres {
			text := core
			if pre != "" {
				text += "-" + pre
			}

			all = append(all, text)
		}
	}

	for _, left := range all {
		for _, right := range all {
			got, want := manifest.CompareVersions(left, right), refCompare(left, right)
			if got != want {
				t.Fatalf("CompareVersions(%q, %q) = %d, want %d", left, right, got, want)
			}
		}
	}
}

func TestValidVersion(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "version.tsv", 3) {
		if got := manifest.ValidVersion(row[0]); got != (row[1] == "ok") {
			t.Errorf("ValidVersion(%q) = %v, want %s", row[0], got, row[1])
		}
	}

	for _, row := range tsv(t, "order.tsv", 3) {
		for _, text := range row[:2] {
			if !manifest.ValidVersion(text) {
				t.Errorf("ValidVersion(%q) = false", text)
			}
		}
	}
}
