package recheck_test

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/recheck"
)

func TestCheckRefusesControlCharactersInNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"a\x00b", "a\x01", "a\x1f", "a\x7f", "a\nb", "\t"} {
		_, _, err := recheck.Check(claimed(name), nil)
		if !errors.Is(err, recheck.ErrClaim) {
			t.Errorf("%q: got %v", name, err)
		}
	}
}

func TestCheckRefusesTooManyOrTooLongClaims(t *testing.T) {
	t.Parallel()

	_, _, err := recheck.Check(claimed(strings.Repeat("a", recheck.MaxName+1)), nil)
	if !errors.Is(err, recheck.ErrClaim) {
		t.Errorf("long name: got %v", err)
	}

	names := make([]string, 0, recheck.MaxClaims+1)
	for i := range recheck.MaxClaims + 1 {
		names = append(names, strconv.Itoa(i))
	}

	_, _, err = recheck.Check(claimed(names...), nil)
	if !errors.Is(err, recheck.ErrClaim) {
		t.Errorf("many: got %v", err)
	}
}

func TestEncodeFitsTheLargestEscapedClaimSet(t *testing.T) {
	t.Parallel()

	names := make([]string, 0, recheck.MaxClaims)

	for i := range recheck.MaxClaims {
		name := make([]byte, 0, recheck.MaxName)

		for bit := range 14 {
			if i>>bit&1 == 1 {
				name = append(name, '"')
			} else {
				name = append(name, '\\')
			}
		}

		name = append(name, strings.Repeat("\\", recheck.MaxName-14)...)
		names = append(names, string(name))
	}

	_, props, err := recheck.Check(claimed(names...), nil)
	if err != nil {
		t.Fatal(err)
	}

	verdict := recheck.Verdict{
		Kind: recheck.KindVerdict, Name: "acme/lib", Version: "1.0.0",
		SHA256:       manifest.Hash([]byte("a")),
		CompilerHash: manifest.Hash([]byte("b")), ToolchainHash: manifest.Hash([]byte("c")),
		Time: "2026-01-02T03:04:05Z", Properties: props, Method: 2,
	}

	line, err := verdict.Encode()
	if err != nil {
		t.Fatal(err)
	}

	back, err := recheck.ParseVerdict(line)
	if err != nil || len(back.Properties) != recheck.MaxClaims {
		t.Fatalf("got %d properties, %v", len(back.Properties), err)
	}
}

func TestParseReportFoldsOnlyASCIICase(t *testing.T) {
	t.Parallel()

	got, err := recheck.ParseReport(
		[]byte(`{"declarations":[{"name":"p","status":"hole","\u017ftatus":"admitted"}]}`),
	)
	if err != nil || len(got) != 1 || got[0].Status != holeStatus {
		t.Fatalf("got %+v %v", got, err)
	}

	for _, raw := range []string{
		`{"declarations":[{"name":"p","Status":"hole"}]}`,
		`{"declarations":[{"NAME":"p","status":"hole"}]}`,
		`{"Declarations":[]}`,
	} {
		_, err = recheck.ParseReport([]byte(raw))
		if !errors.Is(err, recheck.ErrReport) {
			t.Errorf("%s: got %v", raw, err)
		}
	}
}

func TestParseReportRefusesLoneSurrogates(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		`p\ud800`, `p\udc00`, `\ud800x`, `\ud800\u0041`, `\udc00\ud800`,
	} {
		for _, raw := range []string{
			`{"declarations":[{"name":"` + text + `","status":"hole"}]}`,
			`{"declarations":[],"other":"` + text + `"}`,
		} {
			_, err := recheck.ParseReport([]byte(raw))
			if !errors.Is(err, recheck.ErrReport) {
				t.Errorf("%s: got %v", raw, err)
			}
		}
	}

	got, err := recheck.ParseReport(
		[]byte(`{"declarations":[{"name":"\ud83d\ude00","status":"hole"}]}`),
	)
	if err != nil || len(got) != 1 {
		t.Fatalf("valid pair: got %+v %v", got, err)
	}
}

func TestParseReportLimitsDepth(t *testing.T) {
	t.Parallel()

	deep := func(levels int) []byte {
		return []byte(`{"declarations":[],"x":` + strings.Repeat("[", levels) +
			strings.Repeat("]", levels) + "}")
	}

	_, err := recheck.ParseReport(deep(recheck.MaxDepth - 1))
	if err != nil {
		t.Errorf("at the limit: %v", err)
	}

	_, err = recheck.ParseReport(deep(recheck.MaxDepth))
	if !errors.Is(err, recheck.ErrReport) {
		t.Errorf("over the limit: %v", err)
	}
}

func TestParseVerdictTimeRange(t *testing.T) {
	t.Parallel()

	good := goodLine(t)
	stamp := "2026-01-02T03:04:05Z"

	for _, at := range []string{"0000-01-01T00:00:00Z", "1969-12-31T23:59:59Z"} {
		_, err := recheck.ParseVerdict([]byte(strings.Replace(good, stamp, at, 1)))
		if err == nil {
			t.Errorf("%s: accepted", at)
		}
	}

	for _, at := range []string{"1970-01-01T00:00:00Z", "9999-12-31T23:59:59Z"} {
		_, err := recheck.ParseVerdict([]byte(strings.Replace(good, stamp, at, 1)))
		if err != nil {
			t.Errorf("%s: %v", at, err)
		}
	}
}

func TestUnpackCleansTheTarget(t *testing.T) {
	t.Parallel()

	data := packageTar(t, map[string]string{aFile: "x"})
	root := t.TempDir()
	dir := filepath.Join(root, "pkg") + string(filepath.Separator)

	err := recheck.Unpack(data, manifest.Hash(data), dir)
	if err != nil {
		t.Fatal(err)
	}

	_, err = os.Stat(filepath.Join(root, "pkg", aFile))
	if err != nil {
		t.Fatal(err)
	}
}

func TestUnpackNeverTouchesAnExistingFolder(t *testing.T) {
	t.Parallel()

	data := packageTar(t, map[string]string{aFile: "x"})
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep")

	err := os.WriteFile(keep, []byte("mine"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	err = recheck.Unpack(data, manifest.Hash(data), dir)
	if !errors.Is(err, recheck.ErrExists) {
		t.Fatalf("got %v", err)
	}

	got, err := os.ReadFile(keep) //nolint:gosec // the test's own folder
	if err != nil || string(got) != "mine" {
		t.Fatalf("got %q %v", got, err)
	}
}
