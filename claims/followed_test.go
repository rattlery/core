package claims_test

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
)

const (
	alone      = "app: "
	own        = "own: "
	otherBuild = "other/BUILD.bazel"
)

func TestADependencyThroughAnAliasIsClaimed(t *testing.T) {
	t.Parallel()

	all := map[string]string{
		rootBuild: rulesLoad + `rattle_library(name = "app", deps = ["//cipher"])` + "\n",
		libFile:   source,
		"cipher/BUILD.bazel": rulesLoad + `rattle_library(name = "own_cipher")` + "\n" +
			`alias(name = "cipher", actual = ":own_cipher", visibility = ["//visibility:public"])` + "\n",
		"cipher/src/lib.rt": source,
	}
	dir := files(t, all)

	got := scopes(t, dir, taken())
	if !slices.Equal(got, []string{alone, "own_cipher: "}) {
		t.Error(got)
	}

	without := scopes(t, dir)
	if !slices.Equal(without, got) {
		t.Error("without stated names", without)
	}
}

func TestOnlyPlainShortAliasesAreFollowed(t *testing.T) {
	t.Parallel()

	chain := func(aliases int) string {
		var out strings.Builder

		for link := range aliases - 1 {
			fmt.Fprintf(&out, "alias(name = \"a%d\", actual = \":a%d\")\n", link, link+1)
		}

		return out.String() + `alias(name = "a` + strconv.Itoa(aliases-1) + `", actual = ":own")`
	}

	cases := map[string]struct {
		build   string
		claimed bool
	}{
		"a chain at the limit": {chain(8), true},
		"a chain over it":      {chain(9), false},
		"a cycle": {
			`alias(name = "a0", actual = ":a1")` + "\n" + `alias(name = "a1", actual = ":a0")`,
			false,
		},
		"a select": {
			`alias(name = "a0", actual = select({"//conditions:default": ":own"}))`, false,
		},
		"another module": {`alias(name = "a0", actual = "@other//c:own")`, false},
		"not a library":  {`alias(name = "a0", actual = ":src/lib.rt")`, false},
		"an unknown attribute": {
			`alias(name = "a0", actual = ":own", compatible_with = [])`,
			false,
		},
	}

	for what, one := range cases {
		dir := files(t, map[string]string{
			rootBuild: rulesLoad + `rattle_library(name = "app", deps = ["//c:a0"])` + "\n",
			libFile:   source,
			"c/BUILD.bazel": rulesLoad + `rattle_library(name = "own")` + "\n" +
				one.build + "\n",
			"c/src/lib.rt": source,
		})

		want := []string{own}
		if one.claimed {
			want = []string{alone, own}
		}

		if got := scopes(t, dir); !slices.Equal(got, want) {
			t.Error(what, got)
		}
	}
}

func TestAnAliasToAnUnprovedLibraryLeavesOnlyItsUserOut(t *testing.T) {
	t.Parallel()

	const alias = `alias(name = "cipher", actual = ":own_cipher")` + "\n"

	unproved := `rattle_library(name = "weak", proved = False)` + "\n"
	cases := map[string]string{
		"the target":       `rattle_library(name = "own_cipher", proved = False)` + "\n" + alias,
		"below the target": `alias(name = "cipher", actual = "//examples/mid:own_cipher")` + "\n",
	}

	for what, one := range cases {
		all := map[string]string{
			rootBuild:            rulesLoad + `rattle_library(name = "app", deps = ["//cipher"])` + "\n",
			libFile:              source,
			otherBuild:           rulesLoad + `rattle_library(name = "other")` + "\n",
			"other/src/lib.rt":   source,
			"cipher/BUILD.bazel": rulesLoad + one,
			"cipher/src/lib.rt":  source,
			"examples/mid/BUILD.bazel": rulesLoad +
				`rattle_library(name = "own_cipher", deps = ["//weak"])` + "\n",
			"examples/mid/src/lib.rt": source,
			"weak/BUILD.bazel":        rulesLoad + unproved,
			"weak/src/lib.rt":         source,
		}

		bundle, err := claims.Package(files(t, all))
		if err != nil {
			t.Error(what, err)

			continue
		}

		got := make([]string, 0, len(bundle.Libraries))
		for _, plan := range bundle.Libraries {
			got = append(got, plan.Library)
		}

		if slices.Contains(got, "app") || !slices.Contains(got, "other") {
			t.Error(what, got)
		}

		left := "there is no rattle_library //cipher:cipher"
		if !strings.Contains(strings.Join(bundle.Warnings, "\n"), left) {
			t.Error(what, bundle.Warnings)
		}
	}
}

func TestALongAliasChainIsRefusedFast(t *testing.T) {
	t.Parallel()

	const length = 1000

	chain := make([]string, 1, length+1)
	chain[0] = rulesLoad + `rattle_library(name = "own")`

	for link := range length {
		next := "a" + strconv.Itoa(link+1)
		if link == length-1 {
			next = "own"
		}

		chain = append(chain, `alias(name = "a`+strconv.Itoa(link)+`", actual = ":`+next+`")`)
	}

	deps := strings.Repeat(`"//c:a0",`, length)
	dir := files(t, map[string]string{
		rootBuild:       rulesLoad + `rattle_library(name = "app", deps = [` + deps + `])` + "\n",
		libFile:         source,
		"c/BUILD.bazel": strings.Join(chain, "\n") + "\n",
		"c/src/lib.rt":  source,
	})

	start := time.Now()
	got := scopes(t, dir)

	if !slices.Equal(got, []string{own}) {
		t.Error(got)
	}

	if took := time.Since(start); took > 5*time.Second {
		t.Error("took", took)
	}
}

func TestARepositoryRuleKeepsTheNameThatWorked(t *testing.T) {
	t.Parallel()

	for _, repo := range []string{"coil_src", "c"} {
		dir := using(t, []string{coil}, `"@c//x:y"`)
		module := `bazel_dep(name = "coil", repo_name = "c")` + "\n" +
			`git_repository = use_repo_rule(` +
			`"@bazel_tools//tools/build_defs/repo:git.bzl", "git_repository")` + "\n" +
			`git_repository(name = "` + repo + `", remote = "https://` + coil + `.git")` + "\n"
		write(t, dir+"/MODULE.bazel", module)

		got := scopes(t, dir, ruled())
		if !slices.Equal(got, []string{onCoil}) {
			t.Error(repo, got)
		}
	}
}

func ruled() claims.Options { return claims.Options{StatedNames: true, RepoRules: true, Sources: nil} }

func TestADependencyNamedByARepositoryRuleIsRestedOn(t *testing.T) {
	t.Parallel()

	dir := using(t, []string{coil}, `"@coil//x:y"`)
	module := `git_repository = use_repo_rule(` +
		`"@bazel_tools//tools/build_defs/repo:git.bzl", "git_repository")` + "\n" +
		`git_repository(name = "coil", remote = "https://` + coil + `.git")` + "\n"
	write(t, dir+"/MODULE.bazel", module)

	got := scopes(t, dir, ruled())
	if !slices.Equal(got, []string{onCoil}) {
		t.Error(got)
	}

	_, err := claims.Package(dir, taken())
	if !errors.Is(err, claims.ErrRefused) {
		t.Error("an entry from before keeps its judgement", err)
	}
}
