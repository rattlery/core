package twin_test

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/twin"
)

const firstHash = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func reference(all []twin.Input) string {
	lines := make([]string, 0, len(all))

	for _, input := range all {
		var err error

		if input.Rule == twin.RuleName {
			_, _, err = manifest.ParseName("a/" + input.Text)
		} else {
			_, err = manifest.ParseHash(input.Text)
		}

		if err != nil {
			lines = append(lines, "refuse")
		} else {
			lines = append(lines, "ok")
		}
	}

	return strings.Join(lines, "\n") + "\n"
}

func vectors(t *testing.T, name string) string {
	t.Helper()

	tsv, err := fs.ReadFile(os.DirFS("../testdata/manifest"), name)
	if err != nil {
		t.Fatal(err)
	}

	return string(tsv)
}

func requireInputs(t *testing.T, all []twin.Input, least int, rule string, wants ...string) {
	t.Helper()

	if len(all) < least {
		t.Fatalf("got %d inputs", len(all))
	}

	seen := map[twin.Input]bool{}
	for _, input := range all {
		seen[input] = true
	}

	for _, want := range wants {
		if !seen[twin.Input{Rule: rule, Text: want}] {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestHashesCoverTheVectorsAndTheirVariants(t *testing.T) {
	t.Parallel()

	requireInputs(t, twin.Hashes(vectors(t, "hash.tsv")), 900, twin.RuleHash,
		"", "sha256:"+strings.Repeat("0", 64), firstHash+"\n", "g"+firstHash[1:])
}

func TestNamesCoverTheVectorsAndTheirVariants(t *testing.T) {
	t.Parallel()

	requireInputs(t, twin.Names(vectors(t, "names.tsv")), 5000, twin.RuleName,
		"", "geometry", "geo--metry", "-geometry", "1geometry", "geometry-", "g-ometry",
		"con", "prn", "aux", "nul", "com0", "com1", "com9", "com10", "lpt1", "lpt9", "lpt:",
		strings.Repeat("n", 64), strings.Repeat("n", 65))
}

func TestRequestIsOneRuleAndHexLineEach(t *testing.T) {
	t.Parallel()

	got := twin.Request(
		[]twin.Input{{Rule: twin.RuleHash, Text: ""}, {Rule: twin.RuleName, Text: "a:\n"}},
	)
	if got != "hash \nname 613a0a\n" {
		t.Fatalf("got %q", got)
	}
}

func TestAgreementGivesNoDifference(t *testing.T) {
	t.Parallel()

	all := append(twin.Hashes(vectors(t, "hash.tsv")), twin.Names(vectors(t, "names.tsv"))...)

	diffs, err := twin.Differences(all, reference(all))
	if err != nil || len(diffs) != 0 {
		t.Fatalf("diffs %v, err %v", diffs, err)
	}
}

func TestADifferenceIsNamed(t *testing.T) {
	t.Parallel()

	all := []twin.Input{
		{Rule: twin.RuleHash, Text: firstHash},
		{Rule: twin.RuleHash, Text: "x"},
		{Rule: twin.RuleName, Text: "x"},
		{Rule: twin.RuleName, Text: "con"},
	}

	diffs, err := twin.Differences(all, "refuse\nok\nrefuse\nok\n")
	if err != nil || len(diffs) != 4 {
		t.Fatalf("diffs %v, err %v", diffs, err)
	}
}

func TestAMalformedReplyIsAnError(t *testing.T) {
	t.Parallel()

	for _, reply := range []string{"", "ok\n", "ok\nmaybe\n", "ok\nrefuse\nok\n"} {
		_, err := twin.Differences(
			[]twin.Input{{Rule: twin.RuleName, Text: "a"}, {Rule: twin.RuleName, Text: "b"}},
			reply,
		)
		if err == nil {
			t.Fatalf("reply %q accepted", reply)
		}
	}
}
