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

const (
	ContextStatement    = "rattlery.dev/statement/v1"
	ContextCheckpoint   = "rattlery.dev/checkpoint/v1"
	ContextCosignature  = "rattlery.dev/cosignature/v1"
	ContextTUF          = "rattlery.dev/tuf/v1"
	ContextQueueRequest = "rattlery.dev/queue-request/v1"
	ContextQueueAnswer  = "rattlery.dev/queue-answer/v1"
)

const (
	prefix      = "CompositeAlgorithmSignatures2025"
	label       = "COMPSIG-MLDSA65-Ed25519-SHA512"
	algorithm   = "mldsa65-ed25519"
	keyFileHead = "rattlery-key 1 " + algorithm + " "
	seedLen     = 64
	seedTextLen = 88
	mlPubLen    = mldsa.MLDSA65PublicKeySize
	pubLen      = mlPubLen + ed25519.PublicKeySize
	pubTextLen  = 2648
	mlSigLen    = mldsa.MLDSA65SignatureSize
	sigLen      = mlSigLen + ed25519.SignatureSize
	sigTextLen  = 4500
	maxContext  = 255
	digestLen   = sha512.Size
	rhoLen      = 32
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
	SignDigest(context string, digest [64]byte) ([]byte, error)
}

type PublicKey struct {
	raw string
}

type secretKeys struct {
	ml *mldsa.PrivateKey
	ed ed25519.PrivateKey
}

type seedSigner struct {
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

	return &seedSigner{
		keys: &secretKeys{ml: priv, ed: edKey},
		pub:  PublicKey{raw: string(raw)},
	}, nil
}

func (s *seedSigner) Public() PublicKey {
	return s.pub
}

func (s *seedSigner) String() string {
	return s.pub.ID()
}

func (s *seedSigner) GoString() string {
	return s.pub.ID()
}

func (s *seedSigner) Format(state fmt.State, _ rune) {
	_, err := io.WriteString(state, s.pub.ID())
	if err != nil {
		return
	}
}

func (s *seedSigner) LogValue() slog.Value {
	return slog.StringValue(s.pub.ID())
}

//nolint:wrapcheck // the signer returns the error of the ML-DSA call as it is
func (s *seedSigner) SignDigest(context string, digest [64]byte) ([]byte, error) {
	if len(context) > maxContext {
		return nil, ErrBadContext
	}

	rep := representative(context, digest)

	mlSig, err := s.keys.ml.Sign(nil, rep, &mldsa.Options{Context: label})
	if err != nil {
		return nil, err
	}

	return slices.Concat(mlSig, ed25519.Sign(s.keys.ed, rep)), nil
}

func representative(context string, digest [64]byte) []byte {
	out := make([]byte, 0, len(prefix)+len(label)+1+len(context)+digestLen)
	out = append(out, prefix...)
	out = append(out, label...)
	out = append(out, byte(len(context))) //nolint:gosec // length is at most 255
	out = append(out, context...)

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

func Sign(signer Signer, context string, message []byte) ([]byte, error) {
	return signWith(signer, signer.Public(), context, message)
}

//nolint:wrapcheck // an error of the Signer is returned as it is
func signWith(signer Signer, pub PublicKey, context string, message []byte) ([]byte, error) {
	if len(context) > maxContext {
		return nil, ErrBadContext
	}

	sig, err := signer.SignDigest(context, sha512.Sum512(message))
	if err != nil {
		return nil, err
	}

	if len(sig) != sigLen || Verify(pub, context, message, sig) != nil {
		return nil, ErrBadSigner
	}

	return sig, nil
}

//nolint:wrapcheck // an ML-DSA error is returned as it is
func Verify(key PublicKey, context string, message, signature []byte) error {
	if len(context) > maxContext {
		return ErrBadContext
	}

	if len(signature) != sigLen {
		return ErrBadSignature
	}

	if key.raw == "" {
		return ErrInvalidSignature
	}

	rep := representative(context, sha512.Sum512(message))

	mlKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), []byte(key.raw[:mlPubLen]))
	if err != nil {
		return err
	}

	mlErr := mldsa.Verify(mlKey, rep, signature[:mlSigLen], &mldsa.Options{Context: label})
	edOK := verifyChecked([]byte(key.raw[mlPubLen:]), rep, signature[mlSigLen:])

	if mlErr != nil || !edOK {
		return ErrInvalidSignature
	}

	return nil
}
