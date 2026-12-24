package recheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/rattlery/core/claims"
)

const BazelProgram = "bazel"

// UsesBazel tells a package that Bazel proves from one that antt proves.
func UsesBazel(pkg string) bool {
	_, err := os.Stat(filepath.Join(pkg, "antt-project.json"))

	return err != nil || claims.IsBazel(pkg)
}

// BazelModule is the MODULE.bazel a checker writes at the archive root.
func BazelModule(rattle string) []byte {
	return fmt.Appendf(nil,
		"module(name = \"recheck\", version = \"0.0.0\")\n\nbazel_dep(name = \"rattle\")\n"+
			"bazel_dep(name = \"rules_cc\", version = \"0.2.18\")\n"+
			"bazel_dep(name = \"rules_python\", version = \"1.7.0\")\n"+
			"bazel_dep(name = \"rules_shell\", version = \"0.8.0\")\n"+
			"local_path_override(module_name = \"rattle\", path = %q)\n", rattle)
}

// BazelRC is the .bazelrc a checker writes at the archive root.
func BazelRC(repositoryCache string) []byte {
	return []byte(
		"build --incompatible_strict_action_env\nbuild --sandbox_default_allow_network=false\n" +
			"build --repository_cache=" + repositoryCache + "\nbuild --repo_contents_cache=\n" +
			"test --test_output=errors\n",
	)
}

func BazelCommand(outputRoot, verb string, args ...string) []string {
	return append([]string{
		BazelProgram,
		"--batch",
		"--nohome_rc",
		"--nosystem_rc",
		"--output_user_root=" + outputRoot,
		verb,
	}, args...)
}

// BazelVerb is build for a plan without tests, since bazel test exits 4 when it finds none.
func BazelVerb(plan *claims.Plan) string {
	if len(plan.Tests) == 0 {
		return "build"
	}

	return "test"
}

func BazelTargets(plan *claims.Plan) []string {
	label := "//" + plan.Package + ":"
	targets := append(make([]string, 0, 1+len(plan.Tests)), label+plan.Library)

	for _, name := range plan.Tests {
		targets = append(targets, label+name)
	}

	return targets
}

const standardRepository = "@rattle"

// StandardTargets are the BazelTargets of a plan from claims.Standard, as a workspace that
// depends on the module rattle names them. They have no tests, so they are built.
func StandardTargets(plan *claims.Plan) []string {
	targets := BazelTargets(plan)
	for idx := range targets {
		targets[idx] = standardRepository + targets[idx]
	}

	return targets
}

// StandardRefused is BazelRefused for a build of StandardTargets, whose labels Bazel writes with
// the module's repository before them.
func StandardRefused(exit int, stderr string) bool {
	return exit == 1 && failedStandard.MatchString(stderr) && openGoals.MatchString(stderr)
}

// Rattle exits 1 for every failure, so only its two reports of open goals tell a refused proof.
var (
	failedProof = regexp.MustCompile(
		`(?m)(?:^|: )ERROR: [^\n]*: Checking the (?:contracts|theorem) of //\S* failed: \(Exit 1\)`,
	)
	failedStandard = regexp.MustCompile(
		`(?m)(?:^|: )ERROR: [^\n]*: Checking the (?:contracts|theorem) of ` +
			`(?:@@?rattle[+~]?)?//library/\S* failed: \(Exit 1\)`,
	)
	openGoals = regexp.MustCompile(
		"(?m)^error: `[^`\n]+` has goals that (?:its tactic doesn't prove|proofs/ doesn't answer)\r?$",
	)
)

// BazelRefused tells a test of the BazelTargets in which Rattle refused a proof, so no claim is
// proved, from one that could not run.
func BazelRefused(exit int, stderr string) bool {
	return exit == 1 && failedProof.MatchString(stderr) && openGoals.MatchString(stderr)
}

// BazelStatuses is the result of a test of the BazelTargets that passed. A property that the source
// leaves unproved keeps its status.
func BazelStatuses(plan *claims.Plan) []Status {
	statuses := make([]Status, 0, len(plan.Properties))

	for _, prop := range plan.Properties {
		status := prop.Status
		if status == statusProved {
			status = statusAccepted
		}

		statuses = append(statuses, Status{
			Name: prop.Name, Status: status, Says: prop.Says,
			Scope: prop.Scope, Covers: prop.Covers, Statement: prop.Statement,
			ownName: plan.OwnName(prop.Name), uncovered: plan.Uncovered(prop.Covers),
		})
	}

	return statuses
}
