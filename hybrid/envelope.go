package hybrid

import (
	"strings"

	"github.com/rattlery/core/canon"
)

const (
	envelopeHead = `{"format":1,"key":"`
	envelopeMid  = `","sig":"`
	envelopeTail = `"}`
	idLen        = 64
	envelopeLen  = len(envelopeHead) + idLen + len(envelopeMid) + sigTextLen + len(envelopeTail)
)

func Seal(signer Signer, context Context, message []byte) ([]byte, error) {
	pub := signer.Public()

	sig, err := signChecked(signer, pub, context, message)
	if err != nil {
		return nil, err
	}

	keyID := pub.ID()
	sigText := canon.EncodeBase64(sig)
	text := envelopeHead + keyID + envelopeMid + sigText + envelopeTail

	return []byte(text), nil
}

func Open(
	keys func(id string) (PublicKey, bool),
	context Context,
	message, envelope []byte,
) (PublicKey, error) {
	lbl, err := context.label()
	if err != nil {
		return PublicKey{}, err
	}

	return openLabel(keys, lbl, message, envelope)
}

func openLabel(
	keys func(id string) (PublicKey, bool),
	lbl, message, envelope []byte,
) (PublicKey, error) {
	if len(lbl) > maxContext {
		return PublicKey{}, ErrBadContext
	}

	keyID, sig, ok := splitEnvelope(string(envelope))
	if !ok {
		return PublicKey{}, ErrBadEnvelope
	}

	key, found := keys(keyID)
	if !found {
		return PublicKey{}, ErrUnknownKey
	}

	if key.ID() != keyID {
		return PublicKey{}, ErrKeyMismatch
	}

	err := verifyLabel(key, lbl, message, sig)
	if err != nil {
		return PublicKey{}, err
	}

	return key, nil
}

//nolint:nonamedreturns // the names say which of the three results is which
func splitEnvelope(text string) (keyID string, sig []byte, ok bool) {
	if len(text) != envelopeLen || !strings.HasPrefix(text, envelopeHead) ||
		!strings.HasSuffix(text, envelopeTail) {
		return "", nil, false
	}

	body := text[len(envelopeHead) : len(text)-len(envelopeTail)]
	sigText := body[idLen:]

	if !strings.HasPrefix(sigText, envelopeMid) || strings.ContainsFunc(body[:idLen], notLowerHex) {
		return "", nil, false
	}

	sig, ok = decodeBase64(sigText[len(envelopeMid):], sigTextLen)

	return body[:idLen], sig, ok && len(sig) == sigLen
}

func notLowerHex(r rune) bool {
	return (r < '0' || r > '9') && (r < 'a' || r > 'f')
}
