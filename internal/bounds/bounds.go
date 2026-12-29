// Package bounds holds what the fuzz targets ask of every reader of hostile input.
package bounds

import (
	"encoding/json"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	baseTime   = 10 * time.Second
	timeByte   = 150 * time.Microsecond
	baseMemory = 64 << 20
	memoryByte = 2048
)

// Grown repeats text to about size bytes, so that a cost growing faster than the input shows.
func Grown(text string, size int) string {
	if text == "" {
		return ""
	}

	return strings.Repeat(text, max(1, size/len(text)))
}

// Check fails when run takes more time or memory than grows linearly with size.
func Check(t *testing.T, size int, run func()) {
	t.Helper()

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	start := time.Now()

	run()

	took := time.Since(start)

	runtime.ReadMemStats(&after)

	if limit := baseTime + time.Duration(size)*timeByte; took > limit {
		t.Fatalf("%d bytes took %v, over %v", size, took, limit)
	}

	used, limit := after.TotalAlloc-before.TotalAlloc, baseMemory+memoryByte*uint64(max(size, 0))
	if used > limit {
		t.Fatalf("%d bytes allocated %d, over %d", size, used, limit)
	}
}

// RoundTrip fails when value does not come back from its JSON, as invalid UTF-8 would not.
func RoundTrip[T any](t *testing.T, value T) {
	t.Helper()

	out, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("%#v does not encode: %v", value, err)
	}

	var back T

	err = json.Unmarshal(out, &back)
	if err != nil || !reflect.DeepEqual(back, value) || !utf8.Valid(out) {
		t.Fatalf("wrote %#v, read %#v, %v", value, back, err)
	}
}
