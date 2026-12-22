package canon_test

import (
	"bytes"
	"reflect"
	"runtime"
	"testing"

	"github.com/rattlery/core/canon"
)

const (
	allocFactor = 4
	wideInput   = 1 << 20
)

//nolint:paralleltest // it measures the process-wide allocation counter
func TestParseWideArrayMemory(t *testing.T) {
	count := (wideInput - 1) / 2
	data := append([]byte("["), bytes.Repeat([]byte("0,"), count-1)...)
	data = append(data, "0]"...)

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	val, err := canon.Parse(data, canon.MaxInput)

	runtime.ReadMemStats(&after)

	if err != nil || len(val.Items) != count {
		t.Fatalf("got %d items, %v", len(val.Items), err)
	}

	final := uint64(count) * uint64(reflect.TypeFor[canon.Value]().Size())
	if used := after.TotalAlloc - before.TotalAlloc; used > allocFactor*final {
		t.Errorf("allocated %d bytes for a result of %d", used, final)
	}
}
