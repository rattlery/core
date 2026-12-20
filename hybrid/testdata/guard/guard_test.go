package guard

import (
	"testing"

	"github.com/rattlery/core/hybrid"
)

func TestMisuse(t *testing.T) {
	var signer hybrid.Signer

	_, _ = hybrid.Sign(signer, "bogus-in-a-test", nil)
}
