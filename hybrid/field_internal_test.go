package hybrid

import (
	"slices"
	"testing"
)

func TestFieldPrimeIsNotCanonical(t *testing.T) {
	t.Parallel()

	for _, sign := range []byte{0, 0x80} {
		enc := make([]byte, pointLen)
		fieldP.FillBytes(enc)

		slices.Reverse(enc)

		enc[pointLen-1] |= sign

		if canonicalAndNotSmall(enc) {
			t.Fatalf("y = p with sign byte %#x is not canonical and must be refused", sign)
		}
	}
}
