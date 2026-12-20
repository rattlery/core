package archive //nolint:testpackage // longPath is not exported

import (
	"strings"
	"testing"
)

func TestLongPath(t *testing.T) {
	t.Parallel()

	long := `C:\` + strings.Repeat("a", 260)
	unc := `\\host\share\` + strings.Repeat("a", 260)
	short := `C:\` + strings.Repeat("a", 240)
	edge := `C:\` + strings.Repeat("a", 245)

	for name, tcase := range map[string][2]string{
		"long":     {long, `\\?\` + long},
		"unc":      {unc, `\\?\UNC\` + unc[2:]},
		"short":    {short, short},
		"edge":     {edge, `\\?\` + edge},
		"prefixed": {`\\?\` + long, `\\?\` + long},
		"relative": {strings.Repeat("a", 260), strings.Repeat("a", 260)},
	} {
		if got := longPath(tcase[0]); got != tcase[1] {
			t.Errorf("%s: got %q", name, got)
		}
	}
}
