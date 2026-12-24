package claims_test

import (
	"errors"
	"maps"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/manifest"
)

const (
	coil    = "github.com/chalfel/coil"
	venom   = "github.com/chalfel/venom"
	short   = "coil"
	release = "1.0.0"
	plain   = `bazel_dep(name = "coil")`
	onCoil  = "app: rests on " + coil + " " + release
)

func stating(t *testing.T, module, deps string, listed ...string) string {
	t.Helper()

	dir := using(t, listed, deps)
	write(t, dir+"/MODULE.bazel", module)

	return dir
}

func TestAStatedNameIsADeclaredDependency(t *testing.T) {
	t.Parallel()

	for _, label := range []string{"@coil//x:y", "@coil//:coil", "@coil"} {
		got := scopes(t, stating(t, plain, `"`+label+`"`, coil))
		if len(got) != 1 || got[0] != onCoil {
			t.Error(label, got)
		}
	}

	for _, label := range []string{"@@coil//x:y", "@coil:x", "@coil//../x:y", "@other//x:y", "@other"} {
		_, err := claims.Package(stating(t, plain, `"`+label+`"`, coil))
		if !errors.Is(err, claims.ErrRefused) {
			t.Error(label, err)
		}
	}

	_, err := claims.Package(stating(t, plain, `"@coil//x:y"`))
	if !errors.Is(err, claims.ErrRefused) {
		t.Error("nothing listed", err)
	}
}

type repoCase struct {
	want   map[string]string
	module string
	used   []string
	listed []string
}

func oneName(module string) repoCase {
	return repoCase{want: nil, module: module, used: []string{short}, listed: []string{coil}}
}

func repoCases() map[string]repoCase {
	other := "rtly_github.com_chalfel_venom"
	used := func(one repoCase, names ...string) repoCase {
		one.used = names

		return one
	}
	listed := func(one repoCase, names ...string) repoCase {
		one.listed = names

		return one
	}
	gives := func(one repoCase, repo string) repoCase {
		one.want = map[string]string{repo: coil}

		return used(one, repo)
	}
	override := func(module string) string {
		return "\ngit_override(module_name = \"" + module + "\", remote = \"https://" + coil + ".git\")"
	}

	return map[string]repoCase{
		"module name": gives(oneName(plain), short),
		"repo_name": gives(oneName(`bazel_dep(name = "async", repo_name = "aio")`+
			override("async")), "aio"),
		"comment":                  oneName("# " + plain),
		"not used":                 used(oneName(plain)),
		"not listed":               listed(oneName(plain), venom),
		"module name used":         used(oneName(plain), short, "rtly_github.com_chalfel_coil"),
		"short module name used":   used(oneName(plain), short, "rtly_chalfel_coil"),
		"two packages of one name": listed(oneName(plain), coil, "github.com/other/coil"),
		"another dependency's module name": used(listed(oneName(
			`bazel_dep(name = "coil", repo_name = "`+other+`")`), coil, venom), other),
		"one name for two": used(listed(oneName(
			`bazel_dep(name = "coil", repo_name = "io")`+"\n"+
				`bazel_dep(name = "venom", repo_name = "io")`), coil, venom), "io"),
		"name also of an undeclared module": oneName(
			plain + "\n" + `bazel_dep(name = "other", repo_name = "coil")`),
		"two names for one": used(oneName(
			plain+"\n"+`bazel_dep(name = "async")`+override(
				"async",
			)+override(
				short,
			),
		), short, "async"),
		"own module": used(oneName(
			`module(name = "me")`+"\n"+`bazel_dep(name = "coil", repo_name = "me")`), "me"),
	}
}

func listing(names ...string) []manifest.Dep {
	deps := make([]manifest.Dep, 0, len(names))
	for _, name := range names {
		deps = append(deps, manifest.Dep{Name: name, Version: release, Manifest: hash})
	}

	return deps
}

func TestRepoNames(t *testing.T) {
	t.Parallel()

	for name, test := range repoCases() {
		got := claims.RepoNames(
			claims.ReadModuleFile(test.module),
			test.used,
			listing(test.listed...),
		)
		if !maps.Equal(got, test.want) {
			t.Error(name, got)
		}
	}
}

func TestAnOddOrReservedRepoNameIsNotUsed(t *testing.T) {
	t.Parallel()

	for _, odd := range []string{
		"rattle", "bazel_tools", "bazel_skylib", "platforms", "rules_cc", "rules_python",
		"rules_shell", "1coil", "co il", "co/il", "@coil", "co\\til", "",
	} {
		file := claims.ModuleFile{
			Name: "", Deps: []claims.StatedDep{{Module: short, Repo: odd, Source: ""}},
		}

		got := claims.RepoNames(file, []string{odd}, listing(coil))
		if len(got) != 0 {
			t.Error(odd, got)
		}
	}
}

func TestLabelRepos(t *testing.T) {
	t.Parallel()

	got := claims.LabelRepos(
		"# \"@gone//x\"\ndeps = [\"@coil//x:y\", '@aio', \"@@canon//x\", \"//own\", \"@\"]\n",
	)
	if len(got) != 2 || got[0] != "aio" || got[1] != "coil" {
		t.Fatal(got)
	}
}
