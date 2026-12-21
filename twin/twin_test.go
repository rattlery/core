package twin_test

import (
	"os"
	"strings"
	"testing"

	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/twin"
)

func reference(texts []string) string {
	lines := make([]string, 0, len(texts))

	for _, text := range texts {
		_, err := manifest.ParseHash(text)
		if err != nil {
			lines = append(lines, "refuse")
		} else {
			lines = append(lines, "ok")
		}
	}

	return strings.Join(lines, "\n") + "\n"
}

func texts(t *testing.T) []string {
	t.Helper()

	tsv, err := os.ReadFile("../testdata/manifest/hash.tsv")
	if err != nil {
		t.Fatal(err)
	}

	return twin.Texts(string(tsv))
}

func TestTextsCoverTheVectorsAndTheirVariants(t *testing.T) {
	t.Parallel()

	all := texts(t)
	if len(all) < 900 {
		t.Fatalf("got %d inputs", len(all))
	}

	seen := map[string]bool{}
	for _, text := range all {
		seen[text] = true
	}

	first := "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

	for _, want := range []string{"", "sha256:" + strings.Repeat("0", 64), first + "\n", "g" + first[1:]} {
		if !seen[want] {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestRequestIsOneHexLineEach(t *testing.T) {
	t.Parallel()

	if got := twin.Request([]string{"", "a:\n"}); got != "\n613a0a\n" {
		t.Fatalf("got %q", got)
	}
}

func TestAgreementGivesNoDifference(t *testing.T) {
	t.Parallel()

	all := texts(t)

	diffs, err := twin.Differences(all, reference(all))
	if err != nil || len(diffs) != 0 {
		t.Fatalf("diffs %v, err %v", diffs, err)
	}
}

func TestADifferenceIsNamed(t *testing.T) {
	t.Parallel()

	all := []string{"sha256:" + strings.Repeat("0", 64), "x"}

	diffs, err := twin.Differences(all, "refuse\nok\n")
	if err != nil || len(diffs) != 2 {
		t.Fatalf("diffs %v, err %v", diffs, err)
	}
}

func TestAMalformedReplyIsAnError(t *testing.T) {
	t.Parallel()

	for _, reply := range []string{"", "ok\n", "ok\nmaybe\n", "ok\nrefuse\nok\n"} {
		_, err := twin.Differences([]string{"a", "b"}, reply)
		if err == nil {
			t.Fatalf("reply %q accepted", reply)
		}
	}
}
