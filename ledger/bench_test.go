package ledger_test

import (
	"strconv"
	"testing"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/ledger"
	"github.com/rattlery/core/translog"
)

func BenchmarkPublishesOneOwner(b *testing.B) {
	input := loadReplay(b, "strict_owner")
	name := chainName(input.facts)

	for range b.N {
		chain, err := ledger.Reduce(name, input.facts[:2], input.roles, input.blocks)
		if err != nil {
			b.Fatal(err)
		}

		template := input.facts[2]
		prev := ""

		for step := range 20000 {
			next := template
			next.Index = int64(1000 + step*10)
			next.Seal = -1
			next.Counts = 0

			next.Entry = benchEntry(b, template.Entry, step, prev)

			if code := chain.Apply(next); code != "" {
				b.Fatalf("step %d: %s", step, code)
			}

			prev = next.Entry.Hash()
		}
	}
}

//nolint:gocritic,cyclop // the entry is passed whole, one switch rewrites its members
func benchEntry(tb testing.TB, base translog.Entry, step int, prev string) translog.Entry {
	tb.Helper()

	root, err := canon.Parse(base.Encode(), benchMaxEntry)
	if err != nil {
		tb.Fatal(err)
	}

	for idx := range root.Members {
		member := &root.Members[idx]

		switch member.Key {
		case "time":
			member.Value.Number += uint64(step) //nolint:gosec // step is below 20000
		case "version":
			member.Value.Text = "1." + strconv.Itoa(step) + ".0"
		case "evidence":
			member.Value.Text = evidenceOf("bench " + strconv.Itoa(step))
		case "prev":
			if prev != "" {
				member.Value.Text = prev
			}
		default:
		}
	}

	data, err := canon.Encode(root, benchMaxEntry)
	if err != nil {
		tb.Fatal(err)
	}

	entry, err := translog.ParseEntry(data)
	if err != nil {
		tb.Fatal(err)
	}

	return entry
}

const benchMaxEntry = 2048
