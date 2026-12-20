package clock

import (
	"fmt"
	"syscall"
	"time"
)

const (
	staUnsync = 0x40
	timeError = 5
)

func Kernel() (Reading, error) {
	var tx syscall.Timex

	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return Reading{}, fmt.Errorf("clock: adjtimex: %w", err)
	}

	synced := state != timeError && tx.Status&staUnsync == 0

	return Reading{
		Seconds: time.Now().Unix(),
		Bound:   time.Duration(tx.Maxerror) * time.Microsecond,
		Synced:  synced,
	}, nil
}
