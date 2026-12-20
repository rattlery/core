//go:build !linux

package clock

func Kernel() (Reading, error) {
	return Reading{Seconds: 0, Bound: 0, Synced: false, Newest: 0}, ErrUnsynced
}
