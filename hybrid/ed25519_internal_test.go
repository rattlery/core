package hybrid

import (
	"crypto/ed25519"
	"crypto/sha512"
	"math/big"
	"testing"
)

func TestKeyNotOnCurveIsRefused(t *testing.T) {
	t.Parallel()

	for yVal := int64(2); yVal < 100; yVal++ {
		enc := make([]byte, pointLen)
		enc[0] = byte(yVal)

		var pt point

		if decodePoint(&pt, enc) {
			continue
		}

		zeroSig := make([]byte, ed25519.SignatureSize)

		if validKeyPoint(enc) || verifyEd25519(enc, []byte("m"), zeroSig) {
			t.Fatalf("y=%d is not on the curve and must be refused", yVal)
		}

		return
	}

	t.Fatal("no off-curve y found")
}

func TestNonCanonicalRIsRefused(t *testing.T) {
	t.Parallel()

	seed := sha512.Sum512([]byte("ed25519 r test"))
	priv := ed25519.NewKeyFromSeed(seed[:32])
	pub := priv[ed25519.SeedSize:]
	sig := ed25519.Sign(priv, []byte("m"))

	if !verifyEd25519(pub, []byte("m"), sig) {
		t.Fatal("honest signature refused")
	}

	alias := new(big.Int).Add(fieldP, big.NewInt(1))
	raw := alias.FillBytes(make([]byte, pointLen))

	for i, j := 0, pointLen-1; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}

	copy(sig[:pointLen], raw)

	if verifyEd25519(pub, []byte("m"), sig) || canonicalAndNotSmall(raw) {
		t.Fatal("non-canonical R accepted")
	}
}

//nolint:paralleltest // AllocsPerRun refuses parallel tests
func TestVerifySkipsTheTorsionCheck(t *testing.T) {
	seed := sha512.Sum512([]byte("allocation test"))

	signer, err := FromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}

	sig, err := Sign(signer, ContextTUF, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}

	pub := signer.Public()
	edHalf := []byte(pub.raw[mlPubLen:])

	torsion := testing.AllocsPerRun(3, func() { validKeyPoint(edHalf) })
	verify := testing.AllocsPerRun(3, func() {
		if Verify(pub, ContextTUF, []byte("m"), sig) != nil {
			t.Fatal("honest signature refused")
		}
	})

	if torsion < 1000 || verify*10 > torsion {
		t.Errorf("verify allocates %v, the torsion check %v", verify, torsion)
	}
}
