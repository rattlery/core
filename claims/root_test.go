package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

func total(name string) string {
	return "#[total]\nfn " + name + "()\n{}\n"
}

func rooted(t *testing.T, attrs string, sources map[string]string) string {
	t.Helper()

	sources[rootBuild] = rulesLoad + "rattle_library(name = \"a\"" + attrs + ")\n"

	return files(t, sources)
}

func bothLibs() map[string]string {
	return map[string]string{libFile: total("in_rt"), "src/lib.rs": total("in_rs")}
}

func covered(t *testing.T, dir string) []string {
	t.Helper()

	got, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	out := make([]string, 0, len(got.Properties))
	for _, prop := range got.Properties[1:] {
		out = append(out, prop.Covers+" "+prop.Status)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func TestNamedRootIsTheFileThatIsRead(t *testing.T) {
	t.Parallel()

	for root, want := range map[string]string{
		libFile:      "a::in_rt proved",
		"src/lib.rs": "a::in_rs proved",
	} {
		got := covered(t, rooted(t, ", root = \""+root+"\"", bothLibs()))
		if !slices.Equal(got, []string{want}) {
			t.Error(root, got)
		}
	}
}

func TestBothLibsWithoutARootAreNotRead(t *testing.T) {
	t.Parallel()

	if got := covered(t, rooted(t, "", bothLibs())); len(got) != 0 {
		t.Error(got)
	}
}

func TestOtherRootsAreRefused(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]struct {
		sources map[string]string
		root    string
	}{
		"another file": {map[string]string{"src/other.rt": total("f")}, `"src/other.rt"`},
		"above":        {bothLibs(), `"../lib.rt"`},
		"label":        {bothLibs(), `"//x:src/lib.rt"`},
		"select":       {bothLibs(), `select({"//c": "src/lib.rt"})`},
		"a number":     {bothLibs(), `1`},
		"missing":      {map[string]string{libFile: total("f")}, `"src/lib.rs"`},
	} {
		_, err := claims.Package(rooted(t, ", root = "+row.root, row.sources))
		if err == nil {
			t.Error(name)
		}
	}
}

func TestDefaultRootChangesNothing(t *testing.T) {
	t.Parallel()

	one := func(attrs string) []string {
		return covered(t, rooted(t, attrs, map[string]string{libFile: total("f")}))
	}
	if named, plain := one(`, root = "src/lib.rt"`), one(""); !slices.Equal(named, plain) {
		t.Error(named, plain)
	}
}

func TestModulesBelowANamedRootAreRead(t *testing.T) {
	t.Parallel()

	sources := bothLibs()
	sources[libFile] = "mod below;\nmod open;\n"
	sources["src/below.rt"] = total("f")
	sources["src/open.rt"] = total("g")

	got := covered(t, rooted(t, `, root = "src/lib.rt", unproved = ["open"]`, sources))
	if want := []string{"a::below::f proved", "a::open::g assumed"}; !slices.Equal(got, want) {
		t.Error(got)
	}
}
