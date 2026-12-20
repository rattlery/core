package translog_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/translog/note"
)

//nolint:gocritic,unparam // the results are positional by contract; the helper shares one shape
func noteKeys(tb testing.TB) (map[string]hybrid.PublicKey, map[string][]translog.KeyRange) {
	tb.Helper()

	pubs := map[string]hybrid.PublicKey{}

	for _, row := range table(tb, "keys.tsv").rows {
		_, key, err := note.ParseKey(row[2])
		if err != nil {
			tb.Fatal(err)
		}

		pubs[row[0]] = key
	}

	return pubs, nil
}

func witnessSet(tb testing.TB, names, required string) translog.Witnesses {
	tb.Helper()

	pubs, _ := noteKeys(tb)
	rows := map[string]string{}

	for _, row := range table(tb, "keys.tsv").rows {
		rows[row[0]] = row[1]
	}

	keys := map[string][]translog.KeyRange{}

	if names != "-" {
		for key := range strings.SplitSeq(names, ",") {
			name := rows[key]
			keys[name] = append(
				keys[name],
				translog.KeyRange{Key: pubs[key], From: 0, To: 0, Start: nil},
			)
		}
	}

	count := 0
	if required != "-" {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		count, _ = strconv.Atoi(
			required,
		)
	}

	return translog.Witnesses{Keys: keys, Required: count}
}

func hubRanges(tb testing.TB) []translog.KeyRange {
	tb.Helper()

	pubs, _ := noteKeys(tb)

	return []translog.KeyRange{{Key: pubs["hub"], From: 0, To: 0, Start: nil}}
}

func TestNotes(t *testing.T) {
	t.Parallel()

	hub := hubRanges(t)

	for _, row := range table(t, "note.tsv").rows {
		//nolint:varnamelen // short name in a short scope
		name, file, fn, names, required, nowText, want := row[0], row[1], row[2], row[3], row[4], row[5], row[6]
		//nolint:errcheck // the value is a fixture or a fuzz probe
		now, _ := strconv.ParseInt(
			nowText,
			10,
			64,
		)
		data := []byte(read(t, file))

		var err error

		if fn == "VerifyHub" {
			_, err = translog.VerifyHub(data, hub)
		} else {
			_, err = translog.VerifyCheckpoint(data, hub, witnessSet(t, names, required), now)
		}

		wantCode(t, name, err, want)
	}
}
