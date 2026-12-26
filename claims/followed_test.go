package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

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
	if !slices.Equal(got, []string{"app: ", "own_cipher: "}) {
		t.Error(got)
	}

	before := scopes(t, dir, claims.Options{StatedNames: false})
	if !slices.Equal(before, []string{"own_cipher: "}) {
		t.Error("an entry from before keeps its judgement", before)
	}
}

func TestADependencyNamedByARepositoryRuleIsRestedOn(t *testing.T) {
	t.Parallel()

	dir := using(t, []string{coil}, `"@coil//x:y"`)
	module := `git_repository = use_repo_rule(` +
		`"@bazel_tools//tools/build_defs/repo:git.bzl", "git_repository")` + "\n" +
		`git_repository(name = "coil", remote = "https://` + coil + `.git")` + "\n"
	write(t, dir+"/MODULE.bazel", module)

	got := scopes(t, dir, taken())
	if !slices.Equal(got, []string{onCoil}) {
		t.Error(got)
	}
}
