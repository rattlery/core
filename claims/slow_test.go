package claims_test

import (
	"strconv"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/internal/bounds"
	"github.com/rattlery/core/manifest"
)

//nolint:paralleltest // the memory of other tests would count
func TestStringsThatDoNotEndAreReadOnce(t *testing.T) {
	const size = 1 << 16

	for _, text := range []string{
		`"` + bounds.Grown(`\"`, size),
		"'" + bounds.Grown(`\'`, size),
		bounds.Grown(`"\`, size),
	} {
		bounds.Check(t, len(text), func() {
			claims.LabelRepos(text)
			claims.ReadModuleFile(text)
		})
	}
}

//nolint:paralleltest // the memory of other tests would count
func TestManyLabelsAreReadOnceForAllDependencies(t *testing.T) {
	const many, labels = 256, 1 << 23

	file := claims.ModuleFile{Name: "", Deps: nil}
	deps := make([]manifest.Dep, 0, many)

	for range many {
		name := "a" + strconv.Itoa(len(deps))
		file.Deps = append(
			file.Deps,
			claims.StatedDep{Module: name, Repo: name, Source: "", Rule: false},
		)
		deps = append(
			deps,
			manifest.Dep{Name: "github.com/o/" + name, Version: release, Manifest: ""},
		)
	}

	used := make([]string, labels, labels+many)
	for _, dep := range file.Deps {
		used = append(used, dep.Repo)
	}

	var got map[string]string

	bounds.Check(t, 0, func() { got = claims.RepoNames(file, used, deps) })

	if len(got) != many {
		t.Error(len(got))
	}
}
