package ledger_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/ledger"
)

func keyOne() string { return hexOf("key one") }

func operator() string { return hexOf("operator one") }

func hexOf(label string) string {
	sum := sha256.Sum256([]byte(label))

	return hex.EncodeToString(sum[:])
}

const (
	noRight   = "no_right"
	released  = 1797811200
	lapseSpan = 7776000
)

func asError(err error, target **ledger.Error) bool { return errors.As(err, target) }

type anyRoles struct{}

func (anyRoles) Holds(string, string, int64) bool { return true }

func tagOf(label string) string {
	sum := sha256.Sum256([]byte("rattlery ledger vector login " + label))

	return "sha256:" + hex.EncodeToString(sum[:])
}

func evidenceOf(label string) string {
	sum := sha256.Sum256([]byte("evidence " + label))

	return "sha256:" + hex.EncodeToString(sum[:])
}

func ownerFact(tb testing.TB, owner, asker, prev string, now int64) ledger.Fact {
	tb.Helper()

	key := ""
	if !strings.HasPrefix(asker, "operator:") {
		key = `"key":"` + keyOne() + `",`
	}

	if prev != "" {
		prev = `"prev":"` + prev + `",`
	}

	line := fmt.Sprintf(
		`{"by":%q,"evidence":%q,"format":1,%s"kind":"owner","owner":%q,%s"time":%d}`,
		asker, evidenceOf(owner+asker+strconv.FormatInt(now, 10)), key, owner, prev, now,
	)

	return loadFact(tb, []string{"", "10", "-1", "0", line})
}

func reservedNames(tb testing.TB) []string {
	tb.Helper()

	raw, err := os.ReadFile("../spec/reserved.txt")
	if err != nil {
		tb.Fatal(err)
	}

	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

func oldFact(tb testing.TB) ledger.Fact {
	tb.Helper()

	return ownerFact(tb, "oldco", "login:"+tagOf("old"), "", released-lapseSpan)
}

func nameHub(tb testing.TB) *ledger.Hub {
	tb.Helper()

	roles := fakeRoles{{"operator", operator(), 0, 0}}
	hub := ledger.NewHub(roles, reservedNames(tb))

	for _, live := range []string{"acme", "big-corp", "num1"} {
		claim := ledger.Claim{Login: live, Tag: tagOf("live"), Now: released}
		fact := ownerFact(tb, live, "login:"+tagOf("live"), "", released)

		if code := hub.Apply(fact, claim); code != "" {
			tb.Fatalf("setup %s: %s", live, code)
		}
	}

	claim := ledger.Claim{Login: "oldco", Tag: tagOf("old"), Now: released - lapseSpan}

	if code := hub.Apply(oldFact(tb), claim); code != "" {
		tb.Fatalf("setup oldco: %s", code)
	}

	return hub
}

func prevOf(owner, head string) string {
	if owner == "oldco" {
		return head
	}

	return ""
}

func TestHubAdmission(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "names.tsv").rows {
		t.Run(row[0], func(t *testing.T) {
			t.Parallel()

			hub := nameHub(t)
			head := oldFact(t).Entry.Hash()
			now := number(t, row[4])
			asker := "login:" + tagOf(row[3])

			if row[3] == "operator" {
				asker = "operator:" + operator()
			}

			claim := ledger.Claim{Login: row[2], Tag: tagOf(row[3]), Now: now}
			got := hub.Check(ownerFact(t, row[1], asker, prevOf(row[1], head), now), claim)

			want := row[5]
			if want == "ok" {
				want = ""
			}

			if got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestHubRefusesTagOfAnotherLogin(t *testing.T) {
	t.Parallel()

	hub := ledger.NewHub(fakeRoles{}, nil)
	claim := ledger.Claim{Login: "newco", Tag: tagOf("other"), Now: released}

	fact := ownerFact(t, "newco", "login:"+tagOf("new"), "", released)

	if got := hub.Check(fact, claim); got != noRight {
		t.Errorf("got %q", got)
	}
}

func TestFoldRoundTrip(t *testing.T) {
	t.Parallel()

	data := []byte(read(t, "fold/roundtrip.fold"))

	hub, root, err := ledger.LoadHub(data, anyRoles{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	if got := hub.Marshal(root); !bytes.Equal(got, data) {
		t.Errorf("marshal differs from the fold\n got %s\nwant %s", got, data)
	}

	var want struct {
		Findings map[string][]findingJSON `json:"findings"`
		Views    map[string]any           `json:"views"`
		Asof     int64                    `json:"asof"`
	}

	err = json.Unmarshal([]byte(read(t, "fold/roundtrip.want")), &want)
	if err != nil {
		t.Fatal(err)
	}

	for name, findings := range want.Findings {
		chain := hub.Chain(name)
		if chain == nil {
			t.Fatalf("no chain %s", name)
		}

		if got := findingsOf(chain); !reflect.DeepEqual(got, findings) {
			t.Errorf("%s findings\n got %v\nwant %v", name, got, findings)
		}

		got := anyOf(t, viewOf(chain, name, want.Asof))

		if !reflect.DeepEqual(got, want.Views[name]) {
			t.Errorf("%s view\n got %v\nwant %v", name, got, want.Views[name])
		}
	}
}

func TestLoadHubRefusesBadFolds(t *testing.T) {
	t.Parallel()

	good := read(t, "fold/roundtrip.fold")
	cases := map[string]string{
		"format": strings.Replace(good, `"format":1`, `"format":2`, 1),
		"order":  strings.Replace(good, `"index":120`, `"index":100`, 1),
		"empty":  "",
	}

	for label, text := range cases {
		t.Run(label, func(t *testing.T) {
			t.Parallel()

			_, _, err := ledger.LoadHub([]byte(text), anyRoles{}, nil)

			var failure *ledger.Error
			if !asError(err, &failure) || failure.Code != "bad_fold" {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestCheckChangesNothingAndMatchesApply(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "cases.tsv").rows {
		t.Run(row[0], func(t *testing.T) {
			t.Parallel()

			input := loadReplay(t, row[0])
			name := chainName(input.facts)

			chain, err := ledger.Reduce(name, nil, input.roles, input.blocks)
			if err != nil {
				t.Fatal(err)
			}

			for idx := range input.facts {
				before := anyOf(t, viewOf(chain, name, input.asof))
				checked := chain.Check(input.facts[idx])

				after := anyOf(t, viewOf(chain, name, input.asof))

				if !reflect.DeepEqual(before, after) {
					t.Fatalf("check changed the view at %d", input.facts[idx].Index)
				}

				if applied := chain.Apply(input.facts[idx]); applied != checked {
					t.Fatalf("check %q, apply %q at %d", checked, applied, input.facts[idx].Index)
				}
			}
		})
	}
}

func TestPrefixThenApplyEqualsReduce(t *testing.T) {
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

			cut := len(input.facts) / 2

			part, err := ledger.Reduce(name, input.facts[:cut], input.roles, input.blocks)
			if err != nil {
				t.Fatal(err)
			}

			for idx := cut; idx < len(input.facts); idx++ {
				part.Apply(input.facts[idx])
			}

			if !reflect.DeepEqual(
				anyOf(t, viewOf(part, name, input.asof)),
				anyOf(t, viewOf(whole, name, input.asof)),
			) ||
				!reflect.DeepEqual(findingsOf(part), findingsOf(whole)) {
				t.Error("prefix then apply differs from reduce")
			}
		})
	}
}

func TestReduceRefusesBadNameAndOrder(t *testing.T) {
	t.Parallel()

	input := loadReplay(t, table(t, "cases.tsv").rows[0][0])
	name := chainName(input.facts)

	var failure *ledger.Error

	_, err := ledger.Reduce("acme", input.facts, input.roles, input.blocks)
	if !asError(err, &failure) || failure.Code != "bad_name" {
		t.Errorf("name: %v", err)
	}

	swapped := []ledger.Fact{input.facts[1], input.facts[0]}

	_, err = ledger.Reduce(name, swapped, input.roles, input.blocks)
	if !asError(err, &failure) || failure.Code != "bad_order" {
		t.Errorf("order: %v", err)
	}
}

func FuzzLoadHub(f *testing.F) {
	f.Add([]byte(read(f, "fold/roundtrip.fold")))
	f.Add([]byte("{}"))

	f.Fuzz(func(t *testing.T, data []byte) {
		hub, root, err := ledger.LoadHub(data, anyRoles{}, nil)
		if err != nil {
			return
		}

		first := hub.Marshal(root)

		again, againRoot, err := ledger.LoadHub(first, anyRoles{}, nil)
		if err != nil || againRoot != root || !bytes.Equal(again.Marshal(againRoot), first) {
			t.Fatalf("fold does not round-trip: %v", err)
		}
	})
}
