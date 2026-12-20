package accept

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestOwnConstants(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/accept/constants.tsv")
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]int{
		"MAX_FACTS_LINE": maxFactsLine, "MAX_COUNT": maxCount, "MAX_CHECK_OUT": maxCheckOut,
		"MAX_CHECK_MS": maxCheckMS, "MAX_PIN_PUBLISHER": maxPinPublisher,
		"MAX_LOCK_PINS": maxLockPins, "MAX_LOCK": maxLock,
	}
	seen := 0

	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		name, value, found := strings.Cut(line, "\t")
		if !found || strings.HasPrefix(name, "#") {
			continue
		}

		seen++

		if strconv.Itoa(want[name]) != value {
			t.Errorf("%s: code has %d, table has %s", name, want[name], value)
		}
	}

	if seen != len(want) {
		t.Errorf("table has %d rows, code has %d", seen, len(want))
	}
}
