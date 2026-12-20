package manifest_test

import (
	"testing"

	"github.com/rattlery/core/manifest"
)

func TestDevice(t *testing.T) {
	t.Parallel()

	for part, want := range map[string]bool{
		"con": true, "CON": true, "Prn": true, "aux": true, "nul": true,
		"com1": true, "COM9": true, "lpt5": true,
		"com0": false, "com10": false, "console": false, "com1-x": false, "": false, "lpt": false,
	} {
		if got := manifest.Device(part); got != want {
			t.Errorf("Device(%q) = %v", part, got)
		}
	}
}
