package ledger_test

import (
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/ledger"
)

func TestIncrementalFoldEqualsRebuild(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "cases.tsv").rows {
		t.Run(row[0], func(t *testing.T) {
			t.Parallel()

			input := loadReplay(t, row[0])
			name := chainName(input.facts)

			fast, err := ledger.Reduce(name, input.facts, input.roles, input.blocks)
			if err != nil {
				t.Fatal(err)
			}

			slow := ledger.ReduceRebuilding(name, input.facts, input.roles, input.blocks)

			if !reflect.DeepEqual(findingsOf(fast), findingsOf(slow)) ||
				!reflect.DeepEqual(
					anyOf(t, viewOf(fast, name, input.asof)),
					anyOf(t, viewOf(slow, name, input.asof)),
				) {
				t.Error("incremental fold differs from a rebuild at every entry")
			}
		})
	}
}

func unsealed(facts []ledger.Fact) []ledger.Fact {
	out := slices.Clone(facts)
	for idx := range out {
		out[idx].Seal = -1
		out[idx].Counts = 0
	}

	return out
}

func sealedAsLearned(
	tb testing.TB,
	name string,
	input *replay,
) *ledger.Chain {
	tb.Helper()

	live, err := ledger.Reduce(name, nil, input.roles, input.blocks)
	if err != nil {
		tb.Fatal(err)
	}

	open := unsealed(input.facts)
	sealed := make([]bool, len(open))

	learn := func(prior int, below int64) {
		seal := input.facts[prior].Seal
		if sealed[prior] || seal < 0 || seal >= below {
			return
		}

		live.Sealed(open[prior].Index, seal, input.facts[prior].Counts)

		sealed[prior] = true
	}

	for idx := range open {
		for prior := range idx {
			learn(prior, open[idx].Index)
		}

		live.Apply(open[idx])
	}

	for prior := range open {
		learn(prior, math.MaxInt64)
	}

	return live
}

func TestApplyThenSealedEqualsReduce(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "cases.tsv").rows {
		t.Run(row[0], func(t *testing.T) {
			t.Parallel()

			input := loadReplay(t, row[0])
			name := chainName(input.facts)

			whole, err := ledger.Reduce(name, input.facts, input.roles, input.blocks)
			if err != nil {
				t.Fatal(err)
			}

			live := sealedAsLearned(t, name, &input)

			if !reflect.DeepEqual(findingsOf(live), findingsOf(whole)) ||
				!reflect.DeepEqual(
					anyOf(t, viewOf(live, name, input.asof)),
					anyOf(t, viewOf(whole, name, input.asof)),
				) {
				t.Error("apply with later seals differs from reduce")
			}
		})
	}
}

func FuzzSealPositions(f *testing.F) {
	rows := table(f, "cases.tsv").rows

	f.Add(uint8(0), uint8(0), int64(0), int64(0))
	f.Add(uint8(3), uint8(2), int64(1000), int64(1797811300))
	f.Add(uint8(9), uint8(1), int64(5), int64(7))

	f.Fuzz(func(t *testing.T, which, pick uint8, seal, counts int64) {
		input := loadReplay(t, rows[int(which)%len(rows)][0])
		name := chainName(input.facts)
		target := int(pick) % len(input.facts)

		if seal < 0 || counts < 0 {
			t.Skip("negative seal or counts are outside the fuzzed domain")
		}

		changed := slices.Clone(input.facts)
		before := changed[target].Seal
		changed[target].Seal = seal
		changed[target].Counts = counts

		base, err := ledger.Reduce(name, input.facts, input.roles, input.blocks)
		if err != nil {
			t.Fatal(err)
		}

		moved, err := ledger.Reduce(name, changed, input.roles, input.blocks)
		if err != nil {
			t.Fatal(err)
		}

		limit := min(seal, before)
		if before < 0 {
			limit = seal
		}

		if !reflect.DeepEqual(upTo(base, limit), upTo(moved, limit)) {
			t.Errorf("a seal at %d changed a finding at or below %d", seal, limit)
		}
	})
}

func upTo(chain *ledger.Chain, limit int64) []ledger.Finding {
	var out []ledger.Finding

	for _, found := range chain.Findings() {
		if found.Index <= limit {
			out = append(out, found)
		}
	}

	return out
}

type stopKey struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

type stopVersion struct {
	Version   string   `json:"version"`
	State     string   `json:"state"`
	Labels    []string `json:"labels"`
	Withdrawn bool     `json:"withdrawn"`
}

type stopPackage struct {
	Name     string        `json:"name"`
	Versions []stopVersion `json:"versions"`
}

type stopView struct {
	Keys     []stopKey     `json:"keys"`
	Packages []stopPackage `json:"packages"`
	Released bool          `json:"released"`
}

func versionStops(pkg *stopPackage) []string {
	var out []string

	for _, ver := range pkg.Versions {
		label := pkg.Name + " " + ver.Version

		if ver.State == "revoked" || ver.State == "quarantined" {
			out = append(out, "state "+label)
		}

		if ver.Withdrawn {
			out = append(out, "withdrawn "+label)
		}
	}

	return out
}

func stops(tb testing.TB, view any) []string {
	tb.Helper()

	raw, err := json.Marshal(view)
	if err != nil {
		tb.Fatal(err)
	}

	var owner stopView

	err = json.Unmarshal(raw, &owner)
	if err != nil || owner.Released {
		return nil
	}

	var out []string

	for _, key := range owner.Keys {
		if key.State == "revoked" {
			out = append(out, "key "+key.ID)
		}
	}

	for idx := range owner.Packages {
		out = append(out, versionStops(&owner.Packages[idx])...)
	}

	return out
}

func TestLaterViewNeverUndoesAStop(t *testing.T) {
	t.Parallel()

	offsets := []int64{0, 3600, 259200, 864000, 2592000, 3456000, 8640000}

	for _, row := range table(t, "cases.tsv").rows {
		if strings.HasPrefix(row[0], "product") {
			continue
		}

		t.Run(row[0], func(t *testing.T) {
			t.Parallel()

			input := loadReplay(t, row[0])
			name := chainName(input.facts)

			chain, err := ledger.Reduce(name, input.facts, input.roles, input.blocks)
			if err != nil {
				t.Fatal(err)
			}

			var held []string

			for _, offset := range offsets {
				now := stops(t, chain.Owner(input.asof+offset))
				if now == nil {
					held = nil

					continue
				}

				for _, stop := range held {
					if !slices.Contains(now, stop) {
						t.Errorf(
							"at +%s the stop %q is undone",
							strconv.FormatInt(offset, 10),
							stop,
						)
					}
				}

				held = now
			}
		})
	}
}
