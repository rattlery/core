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
	var timex syscall.Timex

	state, err := syscall.Adjtimex(&timex)
	if err != nil {
		return Reading{}, fmt.Errorf("clock: adjtimex: %w", err)
	}

	synced := state != timeError && timex.Status&staUnsync == 0

	return Reading{
		Seconds: time.Now().Unix(),
		Bound:   time.Duration(timex.Maxerror) * time.Microsecond,
		Synced:  synced,
		Newest:  0,
	}, nil
}
