package verify

import (
	"crypto/sha256"

	"github.com/rattlery/core/ledger"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/trust"
)

const productRtly = "rtly"

type Judgement struct {
	Product  string
	Mode     Mode
	KeyHolds bool
	Bundle   bool
	Advisory bool
	Reused   bool
	Highest  bool
	Keys     int
	Builders int
	Age      int64
}

func refuse(detail string) error { return fail(CodeReleaseRefused, detail) }

func modeFits(product string, mode Mode) bool {
	if product == productRtly {
		return mode == Upgrade || mode == Urgent
	}

	return mode == Install
}

//nolint:cyclop // one ordered judgement
func JudgeRelease(item Judgement) error {
	switch {
	case !modeFits(item.Product, item.Mode):
		return refuse("mode")
	case !item.KeyHolds:
		return refuse("key")
	case item.Product == productRtly && !item.Bundle:
		return refuse("bundle")
	case item.Advisory || item.Reused:
		return refuse("advisory")
	case item.Mode != Install && !item.Highest:
		return refuse("not highest")
	}

	need := 2
	if item.Product == productRtly {
		need = 1
	}

	if item.Keys < need || item.Builders < need {
		return fail(CodeReleaseWait, "rechecks")
	}

	if item.Mode == Upgrade && item.Age < ReleaseDelay {
		return fail(CodeReleaseWait, "delay")
	}

	return nil
}

func Walk(count int, try func(position int) (bool, error)) error {
	var first error

	for position := range min(count, MaxReleaseWalk) {
		listed, err := try(position)
		if !listed {
			continue
		}

		if err == nil {
			return nil
		}

		if first == nil {
			first = err
		}
	}

	if first == nil {
		return refuse("no release lists it")
	}

	return first
}

//nolint:gocritic,revive // the signature is the contract
func Release(
	product string, mode Mode, chain *ledger.Chain, index int64, checksums, bundle []byte,
	roots trust.Bundle, keyless Keyless, now int64,
) error {
	if !modeFits(product, mode) {
		return refuse("mode")
	}

	view := chain.Product(now)
	hash := manifest.Hash(checksums)
	found := -1

	for position, item := range view.Releases {
		if item.Index == index && item.Checksums == hash {
			found = position
		}
	}

	if found < 0 {
		return refuse("no entry")
	}

	if product == productRtly {
		digest := sha256.Sum256(checksums)

		parts, err := keyless.Verify(bundle, digest, nil)
		if err != nil || translog.CIPublisher(parts) != roots.Trust.Workflow {
			return refuse("bundle")
		}
	}

	return ErrNotImplemented
}
