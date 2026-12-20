package verify

import (
	"slices"

	"github.com/rattlery/core/translog"
)

const (
	RoleLife   = 8 * 86400
	StaleGrace = 30 * 86400
)

//nolint:revive // the signature is the contract
func Freshness(now, cosign, expires int64, locked bool, maxAge int64) (bool, error) {
	if cosign-now > translog.WitnessSkew {
		return false, translog.CodeTimeAhead
	}

	if maxAge > 0 && now-cosign > maxAge {
		return false, fail(CodeTrustExpired, "")
	}

	limit := min(expires-1, cosign+RoleLife)
	if now <= limit {
		return false, nil
	}

	if locked && now <= limit+StaleGrace {
		return true, nil
	}

	return false, fail(CodeTrustExpired, "")
}

func cosignTime(cp translog.Checkpoint, required int) int64 {
	times := make([]int64, 0, len(cp.Cosign))
	for _, at := range cp.Cosign {
		times = append(times, at)
	}

	slices.SortFunc(times, func(left, right int64) int {
		switch {
		case left > right:
			return -1
		case left < right:
			return 1
		}

		return 0
	})

	if required < 1 || required > len(times) {
		return 0
	}

	return times[required-1]
}
