package claims_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
)

const alone = "app: "

func TestADependencyThroughAnAliasIsClaimed(t *testing.T) {
	t.Parallel()

	all := map[string]string{
		rootBuild: rulesLoad + `rattle_library(name = "app", deps = ["//cipher"])` + "\n",
		libFile:   source,
		"cipher/BUILD.bazel": rulesLoad + `rattle_library(name = "own_cipher")` + "\n" +
			`alias(name = "cipher", actual = ":own_cipher")` + "\n",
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

func TestALongAliasChainIsReadFast(t *testing.T) {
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

	if !slices.Equal(got, []string{alone, "own: "}) {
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
