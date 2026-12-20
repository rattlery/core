package accept_test

import (
	"bytes"
	"errors"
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
