package recheck_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/recheck"
)

func goodLine(tb testing.TB) string {
	tb.Helper()

	return vectors(tb)[0][1]
}

func TestCheckRefusesNoClaims(t *testing.T) {
	t.Parallel()

	for _, none := range [][]claims.Property{nil, {}} {
		_, _, err := recheck.Check(none, nil)
		if !errors.Is(err, recheck.ErrNoClaims) {
			t.Errorf("got %v", err)
		}
	}
}

func TestCheckRefusesUnknownClaimStatus(t *testing.T) {
	t.Parallel()

	for _, status := range []string{"Proved", "PROVED", "proved ", "", "admitted"} {
		_, _, err := recheck.Check([]claims.Property{claim("a", status)}, nil)
		if !errors.Is(err, recheck.ErrClaim) {
			t.Errorf("%q: got %v", status, err)
		}
	}

	for _, status := range []string{provedStatus, "assumed", "failed"} {
		_, _, err := recheck.Check([]claims.Property{claim("a", status)}, nil)
		if err != nil {
			t.Errorf("%q: got %v", status, err)
		}
	}
}

func TestCheckRefusesDuplicates(t *testing.T) {
	t.Parallel()

	names := recheck.Duplicates(claimed("a", "b", "a", "b", "a", "c"))
	if !slices.Equal(names, []string{"a", "b"}) {
		t.Errorf("claims: got %v", names)
	}

	_, _, err := recheck.Check(claimed("a"), []recheck.Status{
		{
			Name:      "a",
			Status:    holeStatus,
			Says:      "",
			Scope:     "",
			Covers:    "",
			Statement: "",
		},
		{Name: "a", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""},
	})
	if !errors.Is(err, recheck.ErrDuplicate) {
		t.Errorf("statuses: got %v", err)
	}

	_, err = recheck.Compare(claimed("a", "b"), []recheck.Property{
		{Name: "a", Proved: true}, {Name: "a", Proved: false},
	})
	if !errors.Is(err, recheck.ErrVerdict) {
		t.Errorf("checked: got %v", err)
	}
}

type twinCase struct {
	claimed  []claims.Property
	declared []recheck.Status
	proved   []bool
}

func judgeTwins(t *testing.T, label, name string, one *twinCase) {
	t.Helper()

	props, shared, err := recheck.Judge(one.claimed, one.declared)
	if err != nil || !slices.Equal(shared, []string{name}) || len(props) != len(one.proved) {
		t.Fatalf("%s: got %+v %v %v", label, props, shared, err)
	}

	for idx, want := range one.proved {
		if props[idx].Proved != want {
			t.Errorf("%s: got %+v", label, props)
		}
	}

	differing, err := recheck.Differing(one.claimed, props)
	if err != nil || (len(differing) == 0) != !slices.Contains(one.proved, false) ||
		len(differing) > 1 {
		t.Errorf("%s: differing %v %v", label, differing, err)
	}
}

func TestCheckJoinsANameClaimedTwice(t *testing.T) {
	t.Parallel()

	const name = "take.read"

	stated := func(covers string) claims.Property {
		prop := claim(name, provedStatus)
		prop.Covers = covers

		return prop
	}
	found := func(full, status, covers string) recheck.Status {
		return recheck.Status{
			Name: full, Status: status, Says: "", Scope: "", Covers: covers, Statement: "",
		}
	}
	lz4 := found("lz4::"+name, admitted, "lz4::take")
	compact := found("compact::"+name, holeStatus, "compact::take")
	both := []claims.Property{stated("lz4::take"), stated("compact::take")}
	twins := []claims.Property{stated("lz4::take"), stated("lz4::take")}

	for label, one := range map[string]twinCase{
		"one failed":    {both, []recheck.Status{lz4, compact}, []bool{true, false}},
		"reordered":     {[]claims.Property{both[1], both[0]}, []recheck.Status{compact, lz4}, []bool{false, true}},
		"one dropped":   {both, []recheck.Status{lz4}, []bool{true, false}},
		"no covers":     {claimed(name, name), []recheck.Status{lz4, compact}, []bool{false, false}},
		"one for twins": {twins, []recheck.Status{found(name, admitted, "lz4::take")}, []bool{true, true}},
		"twins":         {twins, []recheck.Status{lz4, found("lz4::"+name+".2", admitted, "lz4::take")}, []bool{true, true}},
		"clause numbers": {
			claimed(name, name),
			[]recheck.Status{
				found("a::"+name+".1", admitted, "a::f"), found("a::"+name+".2", admitted, "a::f"),
			},
			[]bool{false, false},
		},
	} {
		judgeTwins(t, label, name, &one)
	}

	_, err := recheck.Compare(claimed(name, name), []recheck.Property{{Name: name, Proved: true}})
	if !errors.Is(err, recheck.ErrVerdict) {
		t.Errorf("dropped from the verdict: got %v", err)
	}
}

func TestCompareRefusesNoClaims(t *testing.T) {
	t.Parallel()

	_, err := recheck.Compare(nil, nil)
	if !errors.Is(err, recheck.ErrNoClaims) {
		t.Fatalf("got %v", err)
	}
}

func TestCheckKeepsClaimOrder(t *testing.T) {
	t.Parallel()

	_, props, err := recheck.Check(claimed("zeta", "alpha", "mid"), nil)
	if err != nil || props[0].Name != "zeta" || props[1].Name != "alpha" || props[2].Name != "mid" {
		t.Fatalf("got %+v %v", props, err)
	}
}

func TestVectorKeepsClaimOrder(t *testing.T) {
	t.Parallel()

	for _, row := range vectors(t) {
		if row[0] != "claim-order" {
			continue
		}

		verdict, err := recheck.ParseVerdict([]byte(row[1]))
		if err != nil || len(verdict.Properties) != 2 || verdict.Properties[0].Name != "zeta" {
			t.Fatalf("got %+v %v", verdict, err)
		}

		return
	}

	t.Fatal("no claim-order vector")
}

func TestParseReportIsStrict(t *testing.T) {
	t.Parallel()

	bad := map[string]string{
		"other key case":   `{"declarations":[{"name":"p","status":"hole","STATUS":"admitted"}]}`,
		"capital key":      `{"Declarations":[{"name":"p","status":"admitted"}]}`,
		"duplicate key":    `{"declarations":[{"name":"p","status":"hole","status":"admitted"}]}`,
		"duplicate list":   `{"declarations":[],"declarations":[]}`,
		"null list":        `{"declarations":null}`,
		"missing list":     `{}`,
		"list not array":   `{"declarations":{}}`,
		"bad utf8":         "{\"declarations\":[{\"name\":\"\xff\",\"status\":\"admitted\"}]}",
		"lone surrogate":   `{"declarations":[{"name":"\ud800","status":"admitted"}]}`,
		"twice declared":   `{"declarations":[{"name":"p","status":"hole"},{"name":"p","status":"admitted"}]}`,
		"no name":          `{"declarations":[{"status":"admitted"}]}`,
		"null status":      `{"declarations":[{"name":"p","status":null}]}`,
		"empty name":       `{"declarations":[{"name":"","status":"admitted"}]}`,
		"item not object":  `{"declarations":["p"]}`,
		"trailing value":   `{"declarations":[]} {}`,
		"not an object":    `[]`,
		"number as string": `{"declarations":[{"name":1,"status":"admitted"}]}`,
	}

	for name, raw := range bad {
		_, err := recheck.ParseReport([]byte(raw))
		if !errors.Is(err, recheck.ErrReport) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	got, err := recheck.ParseReport(
		[]byte(
			`{"antt":1,"declarations":[{"name":"p","status":"hole","kind":"x"}],"axioms":[]}`,
		),
	)
	if err != nil || len(got) != 1 || got[0].Status != holeStatus {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestUnpackLeavesNothingBehindOnRefusal(t *testing.T) {
	t.Parallel()

	data := packageTar(t, map[string]string{aFile: "x", buildFile: "y"})
	root := t.TempDir()

	err := recheck.Unpack(data, manifest.Hash([]byte("other")), filepath.Join(root, "pkg"))
	if !errors.Is(err, archive.CodeHashMismatch) {
		t.Fatalf("got %v", err)
	}

	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("left %v %v", entries, err)
	}
}

func TestUnpackRefusesAnExistingFolder(t *testing.T) {
	t.Parallel()

	data := packageTar(t, map[string]string{aFile: "x"})

	err := recheck.Unpack(data, manifest.Hash(data), t.TempDir())
	if err == nil {
		t.Fatal("accepted")
	}
}

func TestBuildFilesAreMatchedWithoutCase(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"module.bazel", "Workspace", "WORKSPACE.BAZEL", "repo.Bazel", "X.BAZELRC",
	} {
		data := packageTar(t, map[string]string{name: "x"})

		dir := filepath.Join(t.TempDir(), "pkg")
		err := recheck.Unpack(data, manifest.Hash(data), dir)

		entries, readErr := os.ReadDir(dir)
		if err != nil || readErr != nil || len(entries) != 0 {
			t.Errorf("%s: got %v %v %v", name, entries, err, readErr)
		}
	}
}

func TestParseVerdictRefusesMalformed(t *testing.T) {
	t.Parallel()

	good := goodLine(t)
	cases := map[string]string{
		"bad time":       strings.Replace(good, "2026-01-02T03:04:05Z", "not a time", 1),
		"impossible day": strings.Replace(good, "2026-01-02T03:04:05Z", "2026-02-30T03:04:05Z", 1),
		"empty name":     strings.Replace(good, `"name":"acme/lib"`, `"name":""`, 1),
		"bad name":       strings.Replace(good, `"name":"acme/lib"`, `"name":"Acme"`, 1),
		"empty version":  strings.Replace(good, `"version":"1.0.0"`, `"version":""`, 1),
		"bad version":    strings.Replace(good, `"version":"1.0.0"`, `"version":"one"`, 1),
		"empty prop":     strings.Replace(good, `"name":"sorted"`, `"name":""`, 1),
		"too long":       good + strings.Repeat(" ", recheck.MaxLine),
	}

	for name, line := range cases {
		_, err := recheck.ParseVerdict([]byte(line))
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEncodeRefusesMalformed(t *testing.T) {
	t.Parallel()

	verdict, err := recheck.ParseVerdict([]byte(goodLine(t)))
	if err != nil {
		t.Fatal(err)
	}

	verdict.Properties[0].Name = ""

	_, err = verdict.Encode()
	if !errors.Is(err, recheck.ErrVerdict) {
		t.Fatalf("got %v", err)
	}
}
