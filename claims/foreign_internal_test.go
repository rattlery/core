package claims

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestForeignCodeIsReadInLinearTime(t *testing.T) { //nolint:paralleltest // it takes time
	// A quadratic reader needs hours for this, and a loaded machine some seconds.
	const size, most = 2 << 20, 20 * time.Second

	for name, part := range map[string]string{
		"escaped quotes": "x\\\" ", "comments": "/*", "attributes": "#[", "macros": "m!(", "raw": "r#",
		"paths": "#[path=\"a.rs\"]", "includes": "include!(", "externs": "extern{",
	} {
		for _, open := range []string{"", "\""} {
			file := filepath.Join(t.TempDir(), "lib.rt")

			err := os.WriteFile(file, []byte(open+strings.Repeat(part, size/len(part))), 0o600)
			if err != nil {
				t.Fatal(err)
			}

			cache := newForeignCache()
			start := time.Now()

			_, err = cache.readForeign(file)
			if spent := time.Since(start); err != nil || spent > most {
				t.Errorf("%s%s: %v, %v", open, name, spent, err)
			}
		}
	}
}
