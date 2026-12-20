package hybrid

import "testing"

func TestFieldPrimeIsNotCanonical(t *testing.T) {
	t.Parallel()

	for _, sign := range []byte{0, 0x80} {
		enc := make([]byte, pointLen)
		fieldP.FillBytes(enc)

		for i, j := 0, pointLen-1; i < j; i, j = i+1, j-1 {
			enc[i], enc[j] = enc[j], enc[i]
		}

		enc[pointLen-1] |= sign

		if canonicalAndNotSmall(enc) {
			t.Fatalf("y = p with sign byte %#x is not canonical and must be refused", sign)
		}
	}
}
