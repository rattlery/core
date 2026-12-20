package ledger_test

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/ledger"
	"github.com/rattlery/core/translog"
)

type roleRow struct {
	role  string
	key   string
	from  int64
	until int64
}

type fakeRoles []roleRow

func (r fakeRoles) Holds(role, keyID string, index int64) bool {
	for _, row := range r {
		if row.role == role && row.key == keyID && row.from <= index &&
			(row.until == 0 || index < row.until) {
			return true
		}
	}

	return false
}

type blockRow struct {
	file  string
	from  int64
	until int64
}

type fakeBlocks []blockRow

func (b fakeBlocks) Blocked(file string, index int64) bool {
	for _, row := range b {
		if row.file == file && index > row.from && (row.until == 0 || index < row.until) {
			return true
		}
	}

	return false
}

type replay struct {
	roles  fakeRoles
	blocks fakeBlocks
	facts  []ledger.Fact
	asof   int64
}

func number(tb testing.TB, text string) int64 {
	tb.Helper()

	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		tb.Fatal(err)
	}

	return value
}

func loadFact(tb testing.TB, cells []string) ledger.Fact {
	tb.Helper()

	entry, err := translog.ParseEntry([]byte(cells[4]))
	if err != nil {
		tb.Fatalf("entry %s: %v", cells[1], err)
	}

	return ledger.Fact{
		Entry:  entry,
		Index:  number(tb, cells[1]),
		Seal:   number(tb, cells[2]),
		Counts: number(tb, cells[3]),
		Files:  nil,
	}
}

func loadReplay(tb testing.TB, name string) replay {
	tb.Helper()

	var out replay

	for _, line := range strings.Split(strings.TrimSuffix(read(tb, "replay/"+name+".replay"), "\n"), "\n")[1:] {
		cells := strings.SplitN(line, "\t", 5)

		switch cells[0] {
		case "asof":
			out.asof = number(tb, cells[1])
		case "opening":
		case "role":
			out.roles = append(
				out.roles,
				roleRow{cells[1], cells[2], number(tb, cells[3]), number(tb, cells[4])},
			)
		case "block":
			rest := strings.Split(line, "\t")
			out.blocks = append(
				out.blocks,
				blockRow{rest[1], number(tb, rest[2]), number(tb, rest[3])},
			)
		case "fact":
			out.facts = append(out.facts, loadFact(tb, cells))
		case "files":
			last := &out.facts[len(out.facts)-1]
			last.Files = strings.Split(cells[1], ",")
		default:
			tb.Fatalf("unknown row %q", line)
		}
	}

	return out
}

type findingJSON struct {
	Code  string `json:"code"`
	Entry string `json:"entry"`
	Index int64  `json:"index"`
}

func findingsOf(chain *ledger.Chain) []findingJSON {
	found := chain.Findings()
	out := make([]findingJSON, 0, len(found))

	for _, f := range found {
		out = append(out, findingJSON{f.Code, f.Entry, f.Index})
	}

	return out
}

func anyOf(tb testing.TB, value any) any {
	tb.Helper()

	raw, err := json.Marshal(value)
	if err != nil {
		tb.Fatal(err)
	}

	var out any

	err = json.Unmarshal(raw, &out)
	if err != nil {
		tb.Fatal(err)
	}

	return out
}

func viewOf(chain *ledger.Chain, name string, asof int64) any {
	if strings.HasPrefix(name, "product/") {
		return chain.Product(asof)
	}

	return chain.Owner(asof)
}

func chainName(facts []ledger.Fact) string {
	return facts[0].Entry.Chain()
}

func TestReplayVectors(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "cases.tsv").rows {
		t.Run(row[0], func(t *testing.T) {
			t.Parallel()

			input := loadReplay(t, row[0])
			name := chainName(input.facts)

			chain, err := ledger.Reduce(name, input.facts, input.roles, input.blocks)
			if err != nil {
				t.Fatal(err)
			}

			var want struct {
				View     any           `json:"view"`
				Findings []findingJSON `json:"findings"`
			}

			err = json.Unmarshal([]byte(read(t, "replay/"+row[0]+".want")), &want)
			if err != nil {
				t.Fatal(err)
			}

			if got := findingsOf(chain); !reflect.DeepEqual(got, want.Findings) {
				t.Errorf("findings\n got %v\nwant %v", got, want.Findings)
			}

			gotView := anyOf(t, viewOf(chain, name, input.asof))

			if !reflect.DeepEqual(gotView, want.View) {
				t.Errorf("view\n got %v\nwant %v", gotView, want.View)
			}
		})
	}
}
