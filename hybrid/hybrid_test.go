package hybrid_test

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/rattlery/core/hybrid"
)

var (
	errBroken = errors.New("broken source")
	errDown   = errors.New("key process down")
)

//nolint:ireturn // the contract returns the interface
func newSigner(
	tb testing.TB,
	name string,
) hybrid.Signer {
	tb.Helper()

	seed := sha512.Sum512([]byte("hybrid unit test " + name))

	signer, err := hybrid.FromSeed(seed[:])
	if err != nil {
		tb.Fatal(err)
	}

	return signer
}

func TestContextConstants(t *testing.T) {
	t.Parallel()

	got := []string{
		hybrid.ContextStatement.String(), hybrid.ContextCheckpoint.String(),
		hybrid.ContextCosignature.String(), hybrid.ContextTUF.String(),
		hybrid.ContextQueueRequest.String(), hybrid.ContextQueueAnswer.String(),
		hybrid.ContextRoot.String(), hybrid.ContextRelease.String(),
		hybrid.ContextKeyList.String(),
	}

	if !slicesEqual(got, contexts()) {
		t.Errorf("constants %v differ from the contract %v", got, contexts())
	}

	for _, value := range []hybrid.Context{0, 10, 255} {
		if value.String() != "" {
			t.Errorf("context %d has the string %q", value, value.String())
		}
	}
}

func TestContextOutsideTheSixIsBad(t *testing.T) {
	t.Parallel()

	signer := newSigner(t, "bad context")

	sealed, err := hybrid.Seal(signer, hybrid.ContextStatement, nil)
	if err != nil {
		t.Fatal(err)
	}

	lookup := func(string) (hybrid.PublicKey, bool) { return signer.Public(), true }

	for _, value := range []hybrid.Context{0, 10, 255} {
		_, signErr := hybrid.Sign(signer, value, nil)
		_, sealErr := hybrid.Seal(signer, value, nil)
		_, digestErr := signer.SignDigest(value, [64]byte{})
		verifyErr := hybrid.Verify(signer.Public(), value, nil, make([]byte, 3373))
		_, openErr := hybrid.Open(lookup, value, nil, sealed)
		shortErr := hybrid.Verify(signer.Public(), value, nil, nil)

		for name, err := range map[string]error{
			"Sign": signErr, "Seal": sealErr, "SignDigest": digestErr,
			"Verify": verifyErr, "Open": openErr, "Verify with a short signature": shortErr,
		} {
			if !errors.Is(err, hybrid.ErrBadContext) {
				t.Errorf("context %d, %s: got %v", value, name, err)
			}
		}
	}
}

func b64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

func slicesEqual(left, right []string) bool {
	return strings.Join(left, "\n") == strings.Join(right, "\n")
}

func TestEveryContextIsBoundToItself(t *testing.T) {
	t.Parallel()

	signer := newSigner(t, "contexts")
	msg := []byte("message")

	for signed := hybrid.ContextStatement; signed <= hybrid.ContextKeyList; signed++ {
		sig, err := hybrid.Sign(signer, signed, msg)
		if err != nil {
			t.Fatal(err)
		}

		for checked := hybrid.ContextStatement; checked <= hybrid.ContextKeyList; checked++ {
			err = hybrid.Verify(signer.Public(), checked, msg, sig)
			if (checked == signed) != (err == nil) {
				t.Errorf("signed under %s, checked under %s: %v", signed, checked, err)
			}

			if checked != signed && !errors.Is(err, hybrid.ErrInvalidSignature) {
				t.Errorf("wrong error %v", err)
			}
		}
	}
}

func TestOneHalfAloneIsRefused(t *testing.T) {
	t.Parallel()

	signer := newSigner(t, "halves")
	other := newSigner(t, "other halves")
	msg := []byte("message")

	good, err := hybrid.Sign(signer, hybrid.ContextStatement, msg)
	if err != nil {
		t.Fatal(err)
	}

	foreign, err := hybrid.Sign(other, hybrid.ContextStatement, msg)
	if err != nil {
		t.Fatal(err)
	}

	const mlLen = 3309

	mlOnly := append(bytes.Clone(good[:mlLen]), foreign[mlLen:]...)
	edOnly := append(bytes.Clone(foreign[:mlLen]), good[mlLen:]...)

	for name, sig := range map[string][]byte{"ml-dsa only": mlOnly, "ed25519 only": edOnly} {
		err = hybrid.Verify(signer.Public(), hybrid.ContextStatement, msg, sig)
		if !errors.Is(err, hybrid.ErrInvalidSignature) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	err = hybrid.Verify(signer.Public(), hybrid.ContextStatement, msg, good)
	if err != nil {
		t.Errorf("both halves: %v", err)
	}
}

func TestKeyFileWithWrongSeedLength(t *testing.T) {
	t.Parallel()

	for _, size := range []int{0, 1, 32, 63, 65, 96} {
		text := "rattlery-key 1 mldsa65-ed25519 " + b64(make([]byte, size)) + "\n"

		_, err := hybrid.ParseKeyFile([]byte(text))
		if !errors.Is(err, hybrid.ErrBadKeyFile) {
			t.Errorf("%d seed bytes: got %v", size, err)
		}
	}
}

func TestSeedLengthRefused(t *testing.T) {
	t.Parallel()

	_, err := hybrid.FromSeed(make([]byte, 63))
	if !errors.Is(err, hybrid.ErrBadSeed) {
		t.Errorf("FromSeed: %v", err)
	}

	_, err = hybrid.FormatKeyFile(make([]byte, 65))
	if !errors.Is(err, hybrid.ErrBadSeed) {
		t.Errorf("FormatKeyFile: %v", err)
	}
}

func TestGenerateReadsOnceFromTheReader(t *testing.T) {
	t.Parallel()

	fixed := make([]byte, 64)
	for i := range fixed {
		fixed[i] = byte(i)
	}

	reader := &countingReader{inner: bytes.NewReader(append(bytes.Clone(fixed), 0xff)), total: 0}

	seed, signer, err := hybrid.GenerateFrom(reader)
	if err != nil {
		t.Fatal(err)
	}

	want, err := hybrid.FromSeed(fixed)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(seed, fixed) || !bytes.Equal(signer.Public().Bytes(), want.Public().Bytes()) {
		t.Error("seed or key differs from the fixed bytes")
	}

	if reader.total != 64 {
		t.Errorf("read %d bytes, want 64", reader.total)
	}
}

type countingReader struct {
	inner io.Reader
	total int
}

func (r *countingReader) Read(buf []byte) (int, error) {
	n, err := r.inner.Read(buf)
	r.total += n

	return n, err //nolint:wrapcheck // a test reader passes errors through
}

func TestGenerateShortAndFailingRead(t *testing.T) {
	t.Parallel()

	seed, signer, err := hybrid.GenerateFrom(bytes.NewReader(make([]byte, 63)))
	if !errors.Is(err, io.ErrUnexpectedEOF) || seed != nil || signer != nil {
		t.Errorf("short read gave %v, %v, %v", seed, signer, err)
	}

	seed, signer, err = hybrid.GenerateFrom(iotest.ErrReader(errBroken))
	if !errors.Is(err, errBroken) || seed != nil || signer != nil {
		t.Errorf("failing read gave %v, %v, %v", seed, signer, err)
	}
}

func TestGenerateWithSystemRandom(t *testing.T) {
	t.Parallel()

	seed, signer, err := hybrid.Generate()
	if err != nil || len(seed) != 64 {
		t.Fatalf("generate: %v", err)
	}

	again, err := hybrid.FromSeed(seed)
	if err != nil || !bytes.Equal(again.Public().Bytes(), signer.Public().Bytes()) {
		t.Error("seed does not give the same key")
	}
}

func TestZeroPublicKey(t *testing.T) {
	t.Parallel()

	var zero hybrid.PublicKey

	signer := newSigner(t, "zero")

	sig, err := hybrid.Sign(signer, hybrid.ContextStatement, nil)
	if err != nil {
		t.Fatal(err)
	}

	verr := hybrid.Verify(zero, hybrid.ContextStatement, nil, sig)
	if !errors.Is(verr, hybrid.ErrInvalidSignature) {
		t.Error("zero key verified")
	}

	text, err := zero.MarshalText()
	if !errors.Is(err, hybrid.ErrBadPublicKey) || text != nil || zero.Bytes() != nil ||
		zero.ID() != "" {
		t.Error("zero key has a form")
	}

	env, err := hybrid.Seal(signer, hybrid.ContextStatement, nil)
	if err != nil {
		t.Fatal(err)
	}

	lookup := func(string) (hybrid.PublicKey, bool) { return zero, true }

	_, err = hybrid.Open(lookup, hybrid.ContextStatement, nil, env)
	if !errors.Is(err, hybrid.ErrKeyMismatch) {
		t.Errorf("zero key from lookup gave %v", err)
	}
}

func TestPublicKeyTextRoundTrip(t *testing.T) {
	t.Parallel()

	key := newSigner(t, "text").Public()

	text, err := key.MarshalText()
	if err != nil || len(text) != 2648 {
		t.Fatalf("marshal: %v", err)
	}

	var back hybrid.PublicKey

	err = back.UnmarshalText(text)
	if err != nil || back.ID() != key.ID() || len(key.ID()) != 64 {
		t.Errorf("round trip: %v", err)
	}

	back.Bytes()[0] ^= 1

	if back.ID() != key.ID() {
		t.Error("Bytes shares memory with the key")
	}
}

func TestOutsideContextNeverReachesTheSigner(t *testing.T) {
	t.Parallel()

	spy := &spySigner{inner: newSigner(t, "spy"), calls: 0}

	for _, value := range []hybrid.Context{0, 10, 255} {
		_, err := hybrid.Sign(spy, value, nil)
		if !errors.Is(err, hybrid.ErrBadContext) || spy.calls != 0 {
			t.Errorf("sign: %v, %d calls", err, spy.calls)
		}

		_, err = hybrid.Seal(spy, value, nil)
		if !errors.Is(err, hybrid.ErrBadContext) || spy.calls != 0 {
			t.Errorf("seal: %v, %d calls", err, spy.calls)
		}

		_, err = hybrid.Sign(nil, value, nil)
		if !errors.Is(err, hybrid.ErrBadContext) {
			t.Errorf("sign with no signer: %v", err)
		}

		_, err = hybrid.Seal(nil, value, nil)
		if !errors.Is(err, hybrid.ErrBadContext) {
			t.Errorf("seal with no signer: %v", err)
		}
	}
}

type spySigner struct {
	inner hybrid.Signer
	calls int
}

func (s *spySigner) Public() hybrid.PublicKey {
	s.calls++

	return s.inner.Public()
}

//nolint:wrapcheck // a test double passes errors through
func (s *spySigner) SignDigest(ctx hybrid.Context, digest [64]byte) ([]byte, error) {
	s.calls++

	return s.inner.SignDigest(ctx, digest)
}

type fakeSigner struct {
	sign func(ctx hybrid.Context, digest [64]byte) ([]byte, error)
	pub  hybrid.PublicKey
}

func (f fakeSigner) Public() hybrid.PublicKey { return f.pub }

func (f fakeSigner) SignDigest(ctx hybrid.Context, digest [64]byte) ([]byte, error) {
	return f.sign(ctx, digest)
}

//nolint:wrapcheck // a test double passes errors through
func TestBadSigner(t *testing.T) {
	t.Parallel()

	honest := newSigner(t, "honest")
	other := newSigner(t, "impostor")

	cases := map[string]func(hybrid.Context, [64]byte) ([]byte, error){
		"short": func(ctx hybrid.Context, digest [64]byte) ([]byte, error) {
			sig, err := honest.SignDigest(ctx, digest)

			return sig[:len(sig)-1], err
		},
		"flipped bit": func(ctx hybrid.Context, digest [64]byte) ([]byte, error) {
			sig, err := honest.SignDigest(ctx, digest)
			sig[100] ^= 1

			return sig, err
		},
		"another key": other.SignDigest,
		"empty": func(hybrid.Context, [64]byte) ([]byte, error) {
			return nil, nil
		},
	}

	for name, fn := range cases {
		signer := fakeSigner{sign: fn, pub: honest.Public()}

		_, err := hybrid.Sign(signer, hybrid.ContextStatement, []byte("m"))
		if !errors.Is(err, hybrid.ErrBadSigner) {
			t.Errorf("%s: sign gave %v", name, err)
		}

		out, err := hybrid.Seal(signer, hybrid.ContextStatement, []byte("m"))
		if !errors.Is(err, hybrid.ErrBadSigner) || out != nil {
			t.Errorf("%s: seal gave %v", name, err)
		}
	}
}

func TestSignerErrorPassesThrough(t *testing.T) {
	t.Parallel()

	signer := fakeSigner{
		sign: func(hybrid.Context, [64]byte) ([]byte, error) { return nil, errDown },
		pub:  newSigner(t, "down").Public(),
	}

	_, err := hybrid.Sign(signer, hybrid.ContextStatement, nil)
	if !errors.Is(err, errDown) {
		t.Errorf("got %v", err)
	}
}

func TestOpenLooksUpOnceAndOnlyForAGoodForm(t *testing.T) {
	t.Parallel()

	signer := newSigner(t, "lookup")

	env, err := hybrid.Seal(signer, hybrid.ContextStatement, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	lookup := func(string) (hybrid.PublicKey, bool) {
		calls++

		return signer.Public(), true
	}

	_, err = hybrid.Open(lookup, hybrid.ContextStatement, []byte("m"), env)
	if err != nil || calls != 1 {
		t.Errorf("good envelope: %v, %d calls", err, calls)
	}

	calls = 0

	_, err = hybrid.Open(
		lookup,
		hybrid.ContextStatement,
		[]byte("m"),
		append(bytes.Clone(env), ' '),
	)
	if !errors.Is(err, hybrid.ErrBadEnvelope) || calls != 0 {
		t.Errorf("bad envelope: %v, %d calls", err, calls)
	}

	_, err = hybrid.Open(lookup, hybrid.Context(10), []byte("m"), env)
	if !errors.Is(err, hybrid.ErrBadContext) || calls != 0 {
		t.Errorf("outside context: %v, %d calls", err, calls)
	}
}

func TestSealIsHedgedAndOpens(t *testing.T) {
	t.Parallel()

	signer := newSigner(t, "hedged")
	lookup := func(string) (hybrid.PublicKey, bool) { return signer.Public(), true }

	first, err := hybrid.Seal(signer, hybrid.ContextStatement, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}

	second, err := hybrid.Seal(signer, hybrid.ContextStatement, []byte("m"))
	if err != nil || bytes.Equal(first, second) || len(first) != 4594 {
		t.Fatalf("seals are equal or short: %v", err)
	}

	key, err := hybrid.Open(lookup, hybrid.ContextStatement, []byte("m"), second)
	if err != nil || key.ID() != signer.Public().ID() {
		t.Errorf("open: %v", err)
	}
}
