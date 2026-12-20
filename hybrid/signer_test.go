package hybrid_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
)

func TestSignerPrintsOnlyItsKeyID(t *testing.T) {
	t.Parallel()

	seed := bytes.Repeat([]byte{0xab, 0x17}, 32)

	signer, err := hybrid.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	keyID := signer.Public().ID()

	secrets := []string{
		hex.EncodeToString(seed),
		base64.StdEncoding.EncodeToString(seed),
		"171 23",
		"ab17ab17",
	}

	out := printedForms(signer)

	for _, text := range out {
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("output %q holds the seed", text)
			}
		}
	}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		if got := fmt.Sprintf(verb, signer); !strings.Contains(got, keyID) {
			t.Errorf("%s printed %q, want the key id", verb, got)
		}
	}
}

func TestSealReadsThePublicKeyOnce(t *testing.T) {
	t.Parallel()

	first, second := newSigner(t, "first"), newSigner(t, "second")
	calls := 0

	signer := &switchingSigner{
		inner: first,
		pub: func() hybrid.PublicKey {
			calls++

			if calls == 1 {
				return first.Public()
			}

			return second.Public()
		},
	}

	sealed, err := hybrid.Seal(signer, hybrid.ContextStatement, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}

	lookup := func(id string) (hybrid.PublicKey, bool) {
		return first.Public(), id == first.Public().ID()
	}

	_, err = hybrid.Open(lookup, hybrid.ContextStatement, []byte("m"), sealed)
	if err != nil || calls != 1 {
		t.Errorf("open gave %v after %d reads of the public key", err, calls)
	}
}

type switchingSigner struct {
	inner hybrid.Signer
	pub   func() hybrid.PublicKey
}

func (s *switchingSigner) Public() hybrid.PublicKey { return s.pub() }

//nolint:wrapcheck // a test double passes errors through
func (s *switchingSigner) SignDigest(ctx hybrid.Context, digest [64]byte) ([]byte, error) {
	return s.inner.SignDigest(ctx, digest)
}

func TestSignerWithZeroKeyIsBad(t *testing.T) {
	t.Parallel()

	signer := fakeSigner{
		pub:  hybrid.PublicKey{},
		sign: func(hybrid.Context, [64]byte) ([]byte, error) { return make([]byte, 3373), nil },
	}

	_, err := hybrid.Seal(signer, hybrid.ContextStatement, nil)
	if !errors.Is(err, hybrid.ErrBadSigner) {
		t.Errorf("Seal gave %v", err)
	}

	_, err = hybrid.Sign(signer, hybrid.ContextStatement, nil)
	if !errors.Is(err, hybrid.ErrBadSigner) {
		t.Errorf("Sign gave %v", err)
	}
}

func printedForms(signer hybrid.Signer) []string {
	var wrapped struct{ Key hybrid.Signer }

	wrapped.Key = signer

	hidden := struct{ key hybrid.Signer }{signer}
	verbs := []string{
		"%v",
		"%+v",
		"%#v",
		"%s",
		"%d",
		"%x",
		"%X",
		"%q",
		"%t",
		"%c",
		"%e",
		"%U",
		"%b",
		"%o",
		"%T",
		"%p",
	}
	out := make([]string, 0, len(verbs)*5+2)

	for _, verb := range verbs {
		out = append(out, fmt.Sprintf(verb, signer), fmt.Sprintf(verb, wrapped),
			fmt.Sprintf(verb, []hybrid.Signer{signer}), fmt.Sprintf(verb, hidden),
			fmt.Sprintf(verb, &hidden))
	}

	for _, handler := range []func(*bytes.Buffer) slog.Handler{
		func(buf *bytes.Buffer) slog.Handler { return slog.NewTextHandler(buf, nil) },
		func(buf *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(buf, nil) },
	} {
		var buf bytes.Buffer

		slog.New(handler(&buf)).
			Info("signing", slog.Any("signer", signer), slog.Any("again", signer))
		out = append(out, buf.String())
	}

	return out
}
