// Package hybrid is the composite ML-DSA-65 plus Ed25519 signature of Rattlery.
package hybrid

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"github.com/rattlery/core/canon"
)

type Context uint8

const (
	ContextStatement Context = iota + 1
	ContextCheckpoint
	ContextCosignature
	ContextTUF
	ContextQueueRequest
	ContextQueueAnswer
	ContextRoot
	ContextRelease
	ContextKeyList
)

//nolint:cyclop // one case for each context
func (c Context) String() string {
	switch c {
	case ContextStatement:
		return "rattlery.dev/statement/v1"
	case ContextCheckpoint:
		return "rattlery.dev/checkpoint/v1"
	case ContextCosignature:
		return "rattlery.dev/cosignature/v1"
	case ContextTUF:
		return "rattlery.dev/tuf/v1"
	case ContextQueueRequest:
		return "rattlery.dev/queue-request/v1"
	case ContextQueueAnswer:
		return "rattlery.dev/queue-answer/v1"
	case ContextRoot:
		return "rattlery.dev/root/v1"
	case ContextRelease:
		return "rattlery.dev/release/v1"
	case ContextKeyList:
		return "rattlery.dev/key-list/v1"
	default:
		return ""
	}
}

func (c Context) label() ([]byte, error) {
	text := c.String()
	if text == "" {
		return nil, ErrBadContext
	}

	return []byte(text), nil
}

const (
	prefix         = "CompositeAlgorithmSignatures2025"
	compositeLabel = "COMPSIG-MLDSA65-Ed25519-SHA512"
	algorithm      = "mldsa65-ed25519"
	keyFileHead    = "rattlery-key 1 " + algorithm + " "
	seedLen        = 64
	seedTextLen    = 88
	mlPubLen       = mldsa.MLDSA65PublicKeySize
	pubLen         = mlPubLen + ed25519.PublicKeySize
	pubTextLen     = 2648
	mlSigLen       = mldsa.MLDSA65SignatureSize
	sigLen         = mlSigLen + ed25519.SignatureSize
	sigTextLen     = 4500
	maxContext     = 255
	digestLen      = sha512.Size
	rhoLen         = 32
)

var (
	ErrBadContext       = errors.New("bad_context")
	ErrBadSeed          = errors.New("bad_seed")
	ErrBadPublicKey     = errors.New("bad_public_key")
	ErrBadSignature     = errors.New("bad_signature")
	ErrBadEnvelope      = errors.New("bad_envelope")
	ErrUnknownKey       = errors.New("unknown_key")
	ErrKeyMismatch      = errors.New("key_mismatch")
	ErrInvalidSignature = errors.New("invalid_signature")
	ErrBadSigner        = errors.New("bad_signer")
	ErrBadKeyFile       = errors.New("bad_key_file")
)

type Signer interface {
	Public() PublicKey
	SignDigest(context Context, digest [64]byte) ([]byte, error)
}

type PublicKey struct {
	raw string
}

type secretKeys struct {
	ml *mldsa.PrivateKey
	ed ed25519.PrivateKey
}

type seedKey struct {
	keys *secretKeys
	pub  PublicKey
}

//nolint:ireturn // the contract returns the interface
func Generate() ([]byte, Signer, error) {
	return generate(rand.Reader)
}

//nolint:revive,ireturn,wrapcheck // the contract names generate beside Generate and returns the interface
func generate(reader io.Reader) ([]byte, Signer, error) {
	seed := make([]byte, seedLen)

	_, err := io.ReadFull(reader, seed)
	if err != nil {
		return nil, nil, err
	}

	signer, err := FromSeed(seed)
	if err != nil {
		return nil, nil, err
	}

	return seed, signer, nil
}

//nolint:ireturn,wrapcheck // the contract returns the interface and an ML-DSA error as it is
func FromSeed(seed []byte) (Signer, error) {
	if len(seed) != seedLen {
		return nil, ErrBadSeed
	}

	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}

	edKey := ed25519.NewKeyFromSeed(seed[mldsa.PrivateKeySize:])
	raw := slices.Concat(priv.PublicKey().Bytes(), edKey[ed25519.SeedSize:])

	return &seedKey{
		keys: &secretKeys{ml: priv, ed: edKey},
		pub:  PublicKey{raw: string(raw)},
	}, nil
}

func (s *seedKey) Public() PublicKey {
	return s.pub
}

func (s *seedKey) String() string {
	return s.pub.ID()
}

func (s *seedKey) GoString() string {
	return s.pub.ID()
}

func (s *seedKey) Format(state fmt.State, _ rune) {
	_, err := io.WriteString(state, s.pub.ID())
	if err != nil {
		return
	}
}

func (s *seedKey) LogValue() slog.Value {
	return slog.StringValue(s.pub.ID())
}

func (s *seedKey) SignDigest(context Context, digest [64]byte) ([]byte, error) {
	lbl, err := context.label()
	if err != nil {
		return nil, err
	}

	return s.signRepresentative(lbl, digest)
}

func (s *seedKey) signLabel(lbl, message []byte) ([]byte, error) {
	return s.signRepresentative(lbl, sha512.Sum512(message))
}

//nolint:wrapcheck // the error of the ML-DSA call is returned as it is
func (s *seedKey) signRepresentative(lbl []byte, digest [64]byte) ([]byte, error) {
	if len(lbl) > maxContext {
		return nil, ErrBadContext
	}

	rep := representative(lbl, digest)

	mlSig, err := s.keys.ml.Sign(nil, rep, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, err
	}

	return slices.Concat(mlSig, ed25519.Sign(s.keys.ed, rep)), nil
}

func representative(lbl []byte, digest [64]byte) []byte {
	out := make([]byte, 0, len(prefix)+len(compositeLabel)+1+len(lbl)+digestLen)
	out = append(out, prefix...)
	out = append(out, compositeLabel...)
	out = append(out, byte(len(lbl))) //nolint:gosec // length is at most 255
	out = append(out, lbl...)

	return append(out, digest[:]...)
}

func decodeBase64(text string, textLen int) ([]byte, bool) {
	if len(text) != textLen {
		return nil, false
	}

	data, err := canon.DecodeBase64(text)

	return data, err == nil
}

func FormatKeyFile(seed []byte) ([]byte, error) {
	if len(seed) != seedLen {
		return nil, ErrBadSeed
	}

	return []byte(keyFileHead + canon.EncodeBase64(seed) + "\n"), nil
}

//nolint:ireturn // the contract returns the interface
func ParseKeyFile(text []byte) (Signer, error) {
	body, found := strings.CutPrefix(string(text), keyFileHead)
	if !found || len(body) != seedTextLen+1 || body[seedTextLen] != '\n' {
		return nil, ErrBadKeyFile
	}

	seed, ok := decodeBase64(body[:seedTextLen], seedTextLen)
	if !ok || len(seed) != seedLen {
		return nil, ErrBadKeyFile
	}

	return FromSeed(seed)
}

//nolint:wrapcheck // an ML-DSA error is returned as it is
func ParsePublicKey(data []byte) (PublicKey, error) {
	if len(data) != pubLen {
		return PublicKey{}, ErrBadPublicKey
	}

	_, err := mldsa.NewPublicKey(mldsa.MLDSA65(), data[:mlPubLen])
	if err != nil {
		return PublicKey{}, err
	}

	if !slices.ContainsFunc(data[rhoLen:mlPubLen], isNonZero) || !validKeyPoint(data[mlPubLen:]) {
		return PublicKey{}, ErrBadPublicKey
	}

	return PublicKey{raw: string(data)}, nil
}

func isNonZero(b byte) bool {
	return b != 0
}

func (k PublicKey) Bytes() []byte {
	if k.raw == "" {
		return nil
	}

	return []byte(k.raw)
}

func (k PublicKey) ID() string {
	if k.raw == "" {
		return ""
	}

	sum := sha256.Sum256([]byte(algorithm + "\n" + k.raw))

	return hex.EncodeToString(sum[:])
}

func (k PublicKey) MarshalText() ([]byte, error) {
	if k.raw == "" {
		return nil, ErrBadPublicKey
	}

	return []byte(canon.EncodeBase64([]byte(k.raw))), nil
}

func (k *PublicKey) UnmarshalText(text []byte) error {
	data, ok := decodeBase64(string(text), pubTextLen)
	if !ok {
		return ErrBadPublicKey
	}

	parsed, err := ParsePublicKey(data)
	if err != nil {
		return err
	}

	*k = parsed

	return nil
}

func Sign(signer Signer, context Context, message []byte) ([]byte, error) {
	sig, _, err := signChecked(signer, context, message)

	return sig, err
}

//nolint:wrapcheck // an error of the Signer is returned as it is
func signChecked(signer Signer, context Context, message []byte) ([]byte, PublicKey, error) {
	lbl, err := context.label()
	if err != nil {
		return nil, PublicKey{}, err
	}

	pub := signer.Public()

	if own, isOwn := signer.(*seedKey); isOwn {
		sig, signErr := own.signLabel(lbl, message)

		return sig, pub, signErr
	}

	sig, err := signer.SignDigest(context, sha512.Sum512(message))
	if err != nil {
		return nil, PublicKey{}, err
	}

	if len(sig) != sigLen || verifyLabel(pub, lbl, message, sig) != nil {
		return nil, PublicKey{}, ErrBadSigner
	}

	return sig, pub, nil
}

func Verify(key PublicKey, context Context, message, signature []byte) error {
	lbl, err := context.label()
	if err != nil {
		return err
	}

	return verifyLabel(key, lbl, message, signature)
}

//nolint:wrapcheck // an ML-DSA error is returned as it is
func verifyLabel(key PublicKey, lbl, message, signature []byte) error {
	if len(lbl) > maxContext {
		return ErrBadContext
	}

	if len(signature) != sigLen {
		return ErrBadSignature
	}

	if key.raw == "" {
		return ErrInvalidSignature
	}

	rep := representative(lbl, sha512.Sum512(message))

	mlKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), []byte(key.raw[:mlPubLen]))
	if err != nil {
		return err
	}

	mlErr := mldsa.Verify(mlKey, rep, signature[:mlSigLen], &mldsa.Options{Context: compositeLabel})
	edOK := verifyChecked([]byte(key.raw[mlPubLen:]), rep, signature[mlSigLen:])

	if mlErr != nil || !edOK {
		return ErrInvalidSignature
	}

	return nil
}
