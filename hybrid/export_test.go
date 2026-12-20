package hybrid

import "io"

func CheckEd25519(key, message, signature []byte) bool {
	return verifyEd25519(key, message, signature)
}

func GenerateFrom(reader io.Reader) ([]byte, Signer, error) { //nolint:ireturn // mirrors generate
	return generate(reader)
}
