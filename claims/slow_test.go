package claims_test

import (
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/internal/bounds"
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
