package accept_test

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/rattlery/core/accept"
)

const casesDir = "../testdata/cases"

type testCase struct {
	name     string
	manifest []byte
	minTier  accept.Tier
	want     accept.Result
}

func readCase(tb testing.TB, fsys fs.FS, manifestPath string) testCase {
	tb.Helper()

	manifest, err := fs.ReadFile(fsys, manifestPath)
	if err != nil {
		tb.Fatal(err)
	}

	stem := strings.TrimSuffix(manifestPath, ".manifest")

	wantRaw, err := fs.ReadFile(fsys, stem+".want")
	if err != nil {
		tb.Fatal(err)
	}

	fields := strings.Fields(string(wantRaw))
	tcase := testCase{
		name:     stem,
		manifest: manifest,
		minTier:  accept.Tier(fields[0]),
		want:     accept.Result{Accepted: fields[1] == "accept", Code: accept.CodeNone},
	}

	if !tcase.want.Accepted {
		tcase.want.Code = accept.Code(fields[2])
	}

	return tcase
}

func loadCases(tb testing.TB) []testCase {
	tb.Helper()

	fsys := os.DirFS(casesDir)

	files, err := fs.Glob(fsys, "*.manifest")
	if err != nil || len(files) == 0 {
		tb.Fatalf("no cases found: %v", err)
	}

	cases := make([]testCase, 0, len(files))
	for _, file := range files {
		cases = append(cases, readCase(tb, fsys, file))
	}

	return cases
}

func TestCases(t *testing.T) {
	t.Parallel()

	for _, tc := range loadCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := accept.Accept(tc.manifest, tc.minTier); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestEveryCodeHasACase(t *testing.T) {
	t.Parallel()

	codes := []accept.Code{
		accept.CodePolicy,
		accept.CodeManifestSize,
		accept.CodeSyntax,
		accept.CodeNotObject,
		accept.CodeDuplicateKey,
		accept.CodeUnknownField,
		accept.CodeMissingField,
		accept.CodeFieldType,
		accept.CodeFormat,
		accept.CodeName,
		accept.CodeVersion,
		accept.CodeHash,
		accept.CodeArtifactSize,
		accept.CodeTier,
		accept.CodeDepsLimit,
		accept.CodeDepsOrder,
		accept.CodeNotCanonical,
		accept.CodeCacheKey,
		accept.CodeTierTooLow,
	}
	seen := map[accept.Code]bool{}

	for _, tc := range loadCases(t) {
		seen[tc.want.Code] = true
	}

	for _, code := range codes {
		if !seen[code] {
			t.Errorf("no case for %s", code)
		}
	}
}

func TestNoDependencies(t *testing.T) {
	t.Parallel()

	mod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}

	if regexp.MustCompile(`(?m)^\s*(require|replace)\b`).Match(mod) {
		t.Error("go.mod must have no dependencies")
	}
}

func FuzzAccept(f *testing.F) {
	for _, tc := range loadCases(f) {
		f.Add(tc.manifest, string(tc.minTier))
	}

	f.Fuzz(func(t *testing.T, manifest []byte, minTier string) {
		got := accept.Accept(manifest, accept.Tier(minTier))
		if got.Accepted != (got.Code == accept.CodeNone) {
			t.Fatalf("inconsistent result %+v", got)
		}

		if got.Accepted && accept.Accept(manifest, accept.TierSigned).Code != accept.CodeNone {
			t.Fatalf("accepted at %q but not at signed", minTier)
		}
	})
}
