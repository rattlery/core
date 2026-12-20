package translog_test

import (
	"errors"
	"testing"

	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/translog/translogtest"
)

func TestHostClockBehind(t *testing.T) {
	t.Parallel()

	const stamp = 1797811200

	cases := map[string]struct {
		want string
		now  int64
	}{
		"edge":      {"ok", stamp - translog.WitnessSkew},
		"one-under": {"clock_behind", stamp - translog.WitnessSkew - 1},
	}

	for name, row := range cases {
		witness := translog.Witness{
			State: translog.WitnessState{
				Last: translog.Checkpoint{
					Size:   0,
					Root:   translog.XEmptyRoot(),
					Cosign: nil,
				},
				Newest:   stamp,
				Time:     0,
				Times:    nil,
				Advance:  0,
				Openings: nil,
				Open:     false,
				Floor:    0,
				Seal:     0,
				SealSize: 0,
				SealAt:   0,
				Heads:    nil,
				Status:   "",
			},
			Files:     translogtest.NewLogFetcher(nil, nil),
			Hub:       hubRanges(t),
			Witnesses: witnessSet(t, "w1,w2", "1"),
			Now:       row.now,
			Parse:     parseStatusRow,
		}

		next := translog.Checkpoint{Size: 0, Root: translog.XEmptyRoot(), Cosign: nil}
		_, err := witness.Step(next, nil)

		if row.want == "ok" && err != nil && errors.Is(err, translog.CodeClockBehind) {
			t.Errorf("%s: %v", name, err)
		}

		if row.want != "ok" {
			wantCode(t, name, err, row.want)
		}
	}
}
