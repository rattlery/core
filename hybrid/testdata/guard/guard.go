package guard

import "github.com/rattlery/core/hybrid"

const evil = "rattlery.dev/evil/v1"

type holder struct {
	sign func(hybrid.Signer, string, []byte) ([]byte, error)
}

func carry(signer hybrid.Signer, context string) {
	_, _ = hybrid.Sign(signer, context, nil)
}

type remote struct{ signer hybrid.Signer }

func (r remote) Sign(context string, message []byte) {
	_, _ = hybrid.Sign(r.signer, context, message)
}

func Misuse(signer hybrid.Signer) {
	dynamic := evil[:5]

	_, _ = hybrid.Sign(signer, evil, nil)
	_, _ = hybrid.Seal(signer, "rattlery.dev/"+"evil2/v1", nil)
	_, _ = signer.SignDigest(evil, [64]byte{})
	_, _ = hybrid.Sign(signer, dynamic, nil)
	_ = hybrid.Verify(signer.Public(), "rattlery.dev/evil3/v1", nil, nil)

	sign := hybrid.Sign
	_, _ = sign(signer, "bogus-value", nil)

	held := holder{sign: hybrid.Sign}
	_, _ = held.sign(signer, "bogus-field", nil)

	remote{signer: signer}.Sign("bogus-carried", nil)

	_, _ = hybrid.Sign(signer, hybrid.ContextTUF, nil)
	_, _ = hybrid.Sign(signer, "rattlery.dev/"+"tuf/v1", nil)
	remote{signer: signer}.Sign(hybrid.ContextCheckpoint, nil)
	carry(signer, hybrid.ContextStatement)
}
