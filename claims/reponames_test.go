package claims_test

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/recheck"
)

func taken() claims.Options { return claims.Options{StatedNames: true, RepoRules: false, Sources: nil} }

const (
	coil    = "github.com/chalfel/coil"
	venom   = "github.com/chalfel/venom"
	short   = "coil"
	release = "1.0.0"
	plain   = `bazel_dep(name = "coil")`
	onCoil  = "app: rests on " + coil + " " + release
)

func stating(t *testing.T, deps string, listed ...string) string {
	t.Helper()

	dir := using(t, listed, deps)
	write(t, dir+"/MODULE.bazel", plain)

	return dir
}

func TestAStatedNameIsADeclaredDependency(t *testing.T) {
	t.Parallel()

	for _, label := range []string{"@coil//x:y", "@coil//:coil", "@coil"} {
		got := scopes(t, stating(t, `"`+label+`"`, coil), taken())
		if len(got) != 1 || got[0] != onCoil {
			t.Error(label, got)
		}
	}

	for _, label := range []string{"@@coil//x:y", "@coil:x", "@coil//../x:y", "@other//x:y", "@other"} {
		_, err := claims.Package(stating(t, `"`+label+`"`, coil), taken())
		if !errors.Is(err, claims.ErrRefused) {
			t.Error(label, err)
		}
	}

	_, err := claims.Package(stating(t, `"@coil//x:y"`), taken())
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

func TestStatedNamesAreIgnoredUnlessAskedFor(t *testing.T) {
	t.Parallel()

	dir := stating(t, `"@coil//x:y"`, coil)
	for _, opts := range [][]claims.Options{nil, {{StatedNames: false, RepoRules: false, Sources: nil}}} {
		_, err := claims.Package(dir, opts...)
		if !errors.Is(err, claims.ErrRefused) {
			t.Error(opts, err)
		}

		_, err = claims.Locate(dir, "app", opts...)
		if !errors.Is(err, claims.ErrRefused) {
			t.Error(opts, err)
		}
	}

	_, err := claims.Locate(dir, "app", taken())
	if err != nil {
		t.Error(err)
	}
}

func TestEveryNameOfTheCheckersRootFileIsReserved(t *testing.T) {
	t.Parallel()

	root := claims.ReadModuleFile(string(recheck.BazelModule("r")))
	names := make([]string, 0, len(root.Deps))
	names = append(names, root.Name, "checker_cc", "platforms")

	for _, dep := range root.Deps {
		names = append(names, dep.Repo)
	}

	for _, name := range names {
		file := claims.ModuleFile{
			Name: "",
			Deps: []claims.StatedDep{{Module: short, Repo: name, Source: "", Rule: false}},
		}

		got := claims.RepoNames(file, []string{name}, listing(coil))
		if len(got) != 0 {
			t.Error(name, got)
		}
	}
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
		"rattle", "recheck", "checker_cc", "bazel_tools", "bazel_skylib", "platforms", "rules_cc", "rules_python",
		"rules_shell", "1coil", "co il", "co/il", "@coil", "co\\til", "",
	} {
		file := claims.ModuleFile{
			Name: "", Deps: []claims.StatedDep{{Module: short, Repo: odd, Source: "", Rule: false}},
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

func TestModuleReposGivesEachModuleOneName(t *testing.T) {
	t.Parallel()

	names := map[string]string{"b": coil, "a": venom, "c": "nowhere"}
	one := "rtly_x"
	got := claims.ModuleRepos(names, map[string]string{coil: one, venom: one})

	if !maps.Equal(got, map[string]string{one: "a"}) {
		t.Error(got)
	}
}

func TestRepositoryRulesDoNotPushOutABazelDep(t *testing.T) {
	t.Parallel()

	const many = 300

	const rule = `g(name = "r", remote = "https://github.com/a/b.git")`

	bound := `g = use_repo_rule("@bazel_tools//tools/build_defs/repo:git.bzl", "git_repository")`
	module := bound + "\n" + strings.Repeat(rule+"\n", many) + strings.Repeat(plain+"\n", many)
	kept := func(opts claims.Options) [2]int {
		deps, rules := 0, 0

		for _, dep := range claims.ReadModuleFile(module, opts).Deps {
			if dep.Rule {
				rules++
			} else {
				deps++
			}
		}

		return [2]int{deps, rules}
	}

	if got := kept(taken()); got != [2]int{256, 0} {
		t.Error("without rules", got)
	}

	if got := kept(ruled()); got != [2]int{256, 256} {
		t.Error("with rules", got)
	}
}
