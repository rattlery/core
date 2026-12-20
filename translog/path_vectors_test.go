package translog_test

import (
	"strings"
	"testing"

	"github.com/rattlery/core/translog"
)

func TestPaths(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "path.tsv").rows {
		var parts []string
		if row[1] != "" {
			parts = strings.Split(row[1], "|")
		}

		if got := translog.Path(translog.PathKind(row[0]), parts...); got != row[2] {
			t.Errorf("%s %q: %q, want %q", row[0], row[1], got, row[2])
		}
	}
}

func TestTombstones(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"blocked", "quarantined", "withdrawn"} {
		got, err := translog.ParseTombstone([]byte(read(t, "tombstone/"+name+".json")))
		if err != nil || got.Reason != name {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}

	for _, row := range table(t, "tombstone.tsv").rows {
		_, err := translog.ParseTombstone(
			[]byte(row[1]),
		)
		if err == nil {
			t.Errorf("%s: accepted", row[0])
		}
	}
}
