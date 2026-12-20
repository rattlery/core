package accept_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/rattlery/core/accept"
)

func FuzzDecodeInput(f *testing.F) {
	f.Fuzz(func(t *testing.T, input []byte) {
		data, facts, policy, err := accept.DecodeInput(input)
		if err != nil {
			return
		}

		again, err := accept.EncodeInput(data, facts, policy)
		if err != nil || !bytes.Equal(again, input) {
			t.Fatalf("round trip gave %q, %v for %q", again, err, input)
		}
	})
}

func FuzzParseLock(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		lock, err := accept.ParseLock(data)
		if err != nil {
			var fault *accept.LockError
			if !errors.As(err, &fault) || fault.Line < 1 {
				t.Fatalf("bad refusal %v", err)
			}

			return
		}

		if !bytes.Equal(lock.Encode(), data) {
			t.Fatalf("round trip gave %q for %q", lock.Encode(), data)
		}
	})
}

func FuzzParsePolicy(f *testing.F) {
	f.Fuzz(func(t *testing.T, line string) {
		policy, err := accept.ParsePolicy(line)
		if err != nil {
			return
		}

		if policy.String() != line {
			t.Fatalf("String gives %q for %q", policy.String(), line)
		}

		merged, err := accept.ParsePolicy(policy.Merge(policy).String())
		if err != nil || merged.String() != line {
			t.Fatalf("Merge gives %v, %v", merged, err)
		}
	})
}

func FuzzParseResult(f *testing.F) {
	for _, row := range tsv(f, "results.tsv", 3) {
		f.Add(escapes().Replace(row[0]))
	}

	f.Fuzz(func(t *testing.T, line string) {
		result, err := accept.ParseResult(line)
		if err != nil {
			return
		}

		if result.String() != line {
			t.Fatalf("String gives %q for %q", result.String(), line)
		}
	})
}

func FuzzCheck(f *testing.F) {
	f.Add(
		[]byte(readFile(f, "manifest/valid/minimal.json")),
		"key",
		"yanked",
		"signed",
		"any",
		"stale",
		false,
	)
	f.Add([]byte("{"), "ci", "held,revoked", "re-checked", "key", "", true)

	f.Fuzz(
		func(t *testing.T, data []byte, evidence, labels, lowest, publisher, refuse string, rechecked bool) {
			facts := accept.Facts{
				Evidence:  evidence,
				Rechecked: rechecked,
				Labels:    splitList(labels),
			}
			policy := accept.Policy{
				Lowest:    accept.Tier(lowest),
				Publisher: publisher,
				Refuse:    splitList(refuse),
			}

			result, err := accept.Check(data, facts, policy)
			if err != nil {
				if result.String() != "reject " {
					t.Fatalf("error with result %v", result)
				}

				return
			}

			again, err := accept.ParseResult(result.String())
			if err != nil || again.String() != result.String() {
				t.Fatalf("result %q does not parse: %v", result.String(), err)
			}

			input, err := accept.EncodeInput(data, facts, policy)
			if err != nil {
				t.Fatal(err)
			}

			_, gotFacts, gotPolicy, err := accept.DecodeInput(input)
			if err != nil || gotFacts.Evidence != evidence ||
				gotPolicy.String() != policy.String() {
				t.Fatalf("input round trip: %v", err)
			}
		},
	)
}

func splitList(text string) []string {
	if text == "" {
		return nil
	}

	return strings.Split(text, ",")
}
