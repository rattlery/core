package claims_test

import (
	"testing"

	"github.com/rattlery/core/claims"
)

func TestDropOpenLeavesNoMark(t *testing.T) {
	t.Parallel()

	const mark, more = claims.LeftOpen, "only on 64-bit"

	for scope, want := range map[string]string{
		"": "", more: more, mark: "", mark + "; " + more: more,
		mark + "; " + mark + mark + "; " + more: more,
		more + "; " + mark:                      more + "; " + mark,
	} {
		if got := claims.DropOpen(scope); got != want {
			t.Errorf("%q gives %q", scope, got)
		}
	}

	if got := claims.MarkOpen(claims.MarkOpen(more)); got != mark+"; "+more {
		t.Errorf("marked twice: %q", got)
	}

	if got := claims.MarkOpen(""); got != mark {
		t.Errorf("marked: %q", got)
	}
}
