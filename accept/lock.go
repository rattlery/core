package accept

import (
	"errors"
	"strconv"
	"strings"

	"github.com/rattlery/core/manifest"
)

const (
	lockFormat    = "rattlery.dev/lock/v1"
	firstPrinting = 0x21
	lastPrinting  = 0x7e
	pinFields     = 5
	headerLines   = 2
)

type Pin struct{ Name, Version, Manifest, Publisher string }

type Lock struct {
	Policy Policy
	Pins   []Pin
}

//nolint:govet // the field order is the contract
type LockError struct {
	Line   int
	Reason string
}

func (e *LockError) Error() string {
	return "accept: lock line " + strconv.Itoa(e.Line) + ": " + e.Reason
}

var errPin = errors.New("accept: bad pin")

func ParseLock(data []byte) (Lock, error) {
	if len(data) > maxLock {
		return Lock{}, &LockError{Line: 1, Reason: "too large"}
	}

	lines := strings.Split(string(data), "\n")
	unterminated := lines[len(lines)-1] != ""

	if !unterminated {
		lines = lines[:len(lines)-1]
	}

	lock := Lock{Policy: Policy{Lowest: "", Publisher: "", Refuse: nil}, Pins: nil}

	for i, line := range lines {
		reason := addLine(&lock, i+1, line)
		if reason != "" {
			return Lock{}, &LockError{Line: i + 1, Reason: reason}
		}
	}

	switch {
	case unterminated:
		return Lock{}, &LockError{Line: len(lines), Reason: "missing line feed"}
	case len(lines) < headerLines:
		return Lock{}, &LockError{Line: len(lines) + 1, Reason: "missing line"}
	}

	return lock, nil
}

func addLine(lock *Lock, number int, line string) string {
	if strings.Contains(line, "\r") {
		return "carriage return"
	}

	switch number {
	case 1:
		if line != lockFormat {
			return "bad format"
		}
	case headerLines:
		policy, err := ParsePolicy(line)
		if err != nil {
			return "bad policy"
		}

		lock.Policy = policy
	default:
		return addPin(lock, number-headerLines, line)
	}

	return ""
}

func addPin(lock *Lock, count int, line string) string {
	pin, err := parsePin(line)

	switch {
	case count > maxLockPins:
		return "too many pins"
	case err != nil:
		return "bad pin"
	case len(lock.Pins) > 0 && !ascends(lock.Pins[len(lock.Pins)-1], pin):
		return "pin out of order or repeated"
	}

	lock.Pins = append(lock.Pins, pin)

	return ""
}

func ascends(prev, next Pin) bool {
	order := strings.Compare(prev.Name, next.Name)
	if order != 0 {
		return order < 0
	}

	return manifest.CompareVersions(prev.Version, next.Version) < 0
}

func parsePin(line string) (Pin, error) {
	words := strings.Split(line, " ")
	if len(words) != pinFields || words[0] != "pkg" {
		return Pin{}, errPin
	}

	pin := Pin{Name: words[1], Version: words[2], Manifest: words[3], Publisher: words[4]}

	_, _, nameErr := manifest.ParseName(pin.Name)
	_, hashErr := manifest.ParseHash(pin.Manifest)

	if nameErr != nil || hashErr != nil || !manifest.ValidVersion(pin.Version) ||
		!publisherOK(pin.Publisher) {
		return Pin{}, errPin
	}

	return pin, nil
}

func publisherOK(text string) bool {
	if len(text) < 1 || len(text) > maxPinPublisher {
		return false
	}

	for i := range len(text) {
		if text[i] < firstPrinting || text[i] > lastPrinting {
			return false
		}
	}

	return true
}

//nolint:gocritic // the contract passes the lock by value
func (l Lock) Encode() []byte {
	lines := make([]string, 0, headerLines+len(l.Pins))
	lines = append(lines, lockFormat, l.Policy.String())

	for _, pin := range l.Pins {
		lines = append(
			lines,
			strings.Join([]string{"pkg", pin.Name, pin.Version, pin.Manifest, pin.Publisher}, " "),
		)
	}

	return []byte(strings.Join(lines, "\n") + "\n")
}
