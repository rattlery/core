package hybrid

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"strings"
	"testing"
)

func labelKey(t *testing.T) (*seedKey, PublicKey) {
	t.Helper()

	seed := sha512.Sum512([]byte("label twins"))

	signer, err := FromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}

	own, isOwn := signer.(*seedKey)
	if !isOwn {
		t.Fatal("FromSeed does not return a *seedKey")
	}

	pub := own.Public()

	return own, pub
}

func TestNonUTF8LabelRoundTrips(t *testing.T) {
	t.Parallel()

	key, pub := labelKey(t)

	for _, lbl := range [][]byte{{0xff, 0xfe, 0x00}, {}, bytes.Repeat([]byte{'c'}, 255)} {
		sig, err := key.signLabel(lbl, []byte("m"))
		if err != nil {
			t.Fatal(err)
		}

		err = verifyLabel(pub, lbl, []byte("m"), sig)
		if err != nil {
			t.Errorf("label %q: %v", lbl, err)
		}

		sealed, err := signChecked(key, pub, ContextTUF, []byte("m"))
		if err != nil || verifyLabel(pub, lbl, []byte("m"), sealed) == nil {
			t.Errorf("label %q verified a signature under another context: %v", lbl, err)
		}
	}
}

func TestLongLabelIsBadContextFirst(t *testing.T) {
	t.Parallel()

	key, pub := labelKey(t)
	long := []byte(strings.Repeat("c", 256))
	lookup := func(string) (PublicKey, bool) { return pub, true }

	_, signErr := key.signLabel(long, nil)
	verifyErr := verifyLabel(pub, long, nil, nil)
	_, openErr := openLabel(lookup, long, nil, nil)

	for name, err := range map[string]error{"sign": signErr, "verify": verifyErr, "open": openErr} {
		if !errors.Is(err, ErrBadContext) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
