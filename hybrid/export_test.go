package hybrid

import "io"

func CheckEd25519(key, message, signature []byte) bool {
	return verifyEd25519(key, message, signature)
}

func GenerateFrom(reader io.Reader) ([]byte, Signer, error) { //nolint:ireturn // mirrors generate
	return generate(reader)
}

func TwinSign(signer Signer, lbl, message []byte) ([]byte, error) {
	own, isOwn := signer.(*seedKey)
	if !isOwn {
		return nil, ErrBadSigner
	}

	return own.signLabel(
		lbl,
		message,
	)
}

func TwinVerify(key PublicKey, lbl, message, signature []byte) error {
	return verifyLabel(key, lbl, message, signature)
}

func TwinOpen(
	keys func(string) (PublicKey, bool),
	lbl, message, envelope []byte,
) (PublicKey, error) {
	return openLabel(keys, lbl, message, envelope)
}
