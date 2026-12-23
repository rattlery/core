package recheck_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

func TestOpenClaimsOfAnUnbuiltSourceDoNotDiffer(t *testing.T) {
	t.Parallel()

	open := claim("open", "assumed")
	open.Scope = claims.LeftOpen + "; more"

	const hidden = "hidden"

	want := []claims.Property{open, claim(hidden, "assumed")}

	names, err := recheck.Differing(want, []recheck.Property{
		{Name: "open", Proved: false}, {Name: hidden, Proved: false},
	})
	if err != nil || !slices.Equal(names, []string{hidden}) {
		t.Fatalf("got %v %v", names, err)
	}

	out, props, err := recheck.Check(want, []recheck.Status{{
		Name: hidden, Status: "accepted", Says: "", Scope: "", Covers: "", Statement: "",
	}})
	if err != nil || out != recheck.Match || props[0].Proved || !props[1].Proved {
		t.Fatalf("got %v %v %v", out, props, err)
	}
}
