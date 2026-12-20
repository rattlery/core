package verify_test

import "testing"

func TestEveryTableLoadsAsRecords(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"cache.tsv", "cachelist.tsv", "errors.tsv", "fresh.tsv", "install.tsv", "release.tsv",
		"scenarios.tsv", "serve.tsv", "source.tsv", "sums.tsv", "tomb.tsv", "tree.tsv",
	} {
		sheet := table(t, name)
		if got := len(sheet.records()); got != len(sheet.rows) || got == 0 {
			t.Errorf("%s: %d records for %d rows", name, got, len(sheet.rows))
		}
	}
}
