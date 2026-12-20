package accept

import (
	"bytes"
	"errors"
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

func lockFault(data []byte) int {
	_, err := ParseLock(data)

	var fault *LockError
	if !errors.As(err, &fault) {
		return 0
	}

	return fault.Line
}

func pinLine(name, publisher string) string {
	return "pkg " + name + " 1.0.0 sha256:" + strings.Repeat("0", 64) + " " + publisher + "\n"
}

func TestLockSizeBoundary(t *testing.T) {
	t.Parallel()

	head := lockFormat + "\n" + defaultLine + "\n"

	for extra, want := range map[int]int{0: 3, 1: 1} {
		junk := strings.Repeat("x", maxLock-len(head)-1+extra)
		data := []byte(head + junk + "\n")

		if len(data) != maxLock+extra || lockFault(data) != want {
			t.Errorf("%d bytes: fault %d, want %d", len(data), lockFault(data), want)
		}
	}
}

func TestLockPublisherBytes(t *testing.T) {
	t.Parallel()

	head := lockFormat + "\n" + defaultLine + "\n"
	valid := []string{"x", "!", "~", "!~", strings.Repeat("a", maxPinPublisher)}

	for _, publisher := range valid {
		if lockFault([]byte(head+pinLine("a/x", publisher))) != 0 {
			t.Errorf("%q refused", publisher)
		}
	}

	invalid := []string{
		"\x7f",
		"\x1f",
		"\x00",
		"a\x7f",
		"\x1fa",
		"a b",
		"",
		strings.Repeat("a", maxPinPublisher+1),
	}

	for _, publisher := range invalid {
		if lockFault([]byte(head+pinLine("a/x", publisher))) != 3 {
			t.Errorf("%q taken", publisher)
		}
	}

	pins := make([]string, 1, 1+len(valid))
	pins[0] = head

	for i, publisher := range valid {
		pins = append(pins, pinLine("a/x"+strings.Repeat("y", i), publisher))
	}

	all := strings.Join(pins, "")

	lock, err := ParseLock([]byte(all))
	if err != nil || !bytes.Equal(lock.Encode(), []byte(all)) {
		t.Errorf("round trip: %v", err)
	}
}
