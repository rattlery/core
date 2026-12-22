package recheck_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

	err := recheck.CheckUnique(claimed("a", "b", "a"))
	if !errors.Is(err, recheck.ErrDuplicate) {
		t.Errorf("claims: got %v", err)
	}

	err = recheck.CheckUnique(claimed("a", "b"))
	if err != nil {
		t.Errorf("distinct claims: got %v", err)
	}

	_, _, err = recheck.Check(claimed("a"), []recheck.Status{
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
	if !errors.Is(err, recheck.ErrDuplicate) {
		t.Errorf("checked: got %v", err)
	}
}

func TestCheckJoinsANameClaimedTwice(t *testing.T) {
	t.Parallel()

	const truth, lie = "true", "false"

	stated := func(name, statement string) claims.Property {
		prop := claim(name, provedStatus)
		prop.Statement = statement

		return prop
	}
	declared := []recheck.Status{
		{Name: "a", Status: admitted, Says: "", Scope: "", Covers: "", Statement: truth},
		{Name: "b", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""},
	}

	for _, pair := range [][2]string{
		{truth, truth}, {truth, lie}, {lie, truth}, {lie, lie},
	} {
		asked := []claims.Property{
			stated("a", pair[0]), claim("b", provedStatus), stated("a", pair[1]),
		}
		met := pair == [2]string{truth, truth}

		_, props, err := recheck.Check(asked, declared)
		if err != nil || !slices.Equal(props, []recheck.Property{
			{Name: "a", Proved: met}, {Name: "b", Proved: true},
		}) {
			t.Errorf("%v: got %+v %v", pair, props, err)
		}

		names, err := recheck.Differing(asked, props)
		if err != nil || (len(names) == 0) != met || len(names) > 1 {
			t.Errorf("%v: differing %v %v", pair, names, err)
		}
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

	err := recheck.Unpack(data, manifest.Hash(data), filepath.Join(root, "pkg"))
	if !errors.Is(err, recheck.ErrBuildFile) {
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

		err := recheck.Unpack(data, manifest.Hash(data), filepath.Join(t.TempDir(), "pkg"))
		if !errors.Is(err, recheck.ErrBuildFile) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestParseVerdictRefusesMalformed(t *testing.T) {
	t.Parallel()

	good := goodLine(t)
	oneProp := `{"name":"sorted","proved":true}`
	cases := map[string]string{
		"bad time":       strings.Replace(good, "2026-01-02T03:04:05Z", "not a time", 1),
		"impossible day": strings.Replace(good, "2026-01-02T03:04:05Z", "2026-02-30T03:04:05Z", 1),
		"empty name":     strings.Replace(good, `"name":"acme/lib"`, `"name":""`, 1),
		"bad name":       strings.Replace(good, `"name":"acme/lib"`, `"name":"Acme"`, 1),
		"empty version":  strings.Replace(good, `"version":"1.0.0"`, `"version":""`, 1),
		"bad version":    strings.Replace(good, `"version":"1.0.0"`, `"version":"one"`, 1),
		"duplicate prop": strings.Replace(good, oneProp, oneProp+","+oneProp, 1),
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

	verdict.Properties = append(verdict.Properties, verdict.Properties[0])

	_, err = verdict.Encode()
	if !errors.Is(err, recheck.ErrVerdict) {
		t.Fatalf("got %v", err)
	}
}
