package manifest_test

import (
	"testing"

	"github.com/rattlery/core/manifest"
)

func TestUnapproved(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "free.tsv", 3) {
		if got := manifest.Unapproved(row[0]); got != (row[1] == "unapproved") {
			t.Errorf("%s (%s): Unapproved gives %v", row[0], row[2], got)
		}
	}

	if manifest.Unapproved("") {
		t.Error("an empty licence is not unapproved")
	}
}
