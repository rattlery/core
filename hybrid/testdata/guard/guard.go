package guard

import "github.com/rattlery/core/hybrid"

const evil = "rattlery.dev/evil/v1"

func Misuse(signer hybrid.Signer, dynamic string) {
	_, _ = hybrid.Sign(signer, evil, nil)
	_, _ = hybrid.Seal(signer, "rattlery.dev/"+"evil2/v1", nil)
	_, _ = signer.SignDigest(evil, [64]byte{})
	_, _ = hybrid.Sign(signer, dynamic, nil)
	_ = hybrid.Verify(signer.Public(), "rattlery.dev/evil3/v1", nil, nil)
	_, _ = hybrid.Sign(signer, hybrid.ContextTUF, nil)
	_, _ = hybrid.Sign(signer, "rattlery.dev/"+"tuf/v1", nil)
}
