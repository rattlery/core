package claims_test

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

func convertNames(names []string) error {
	decls := make([]string, 0, len(names))
	for _, name := range names {
		decls = append(decls, `{"name":"`+name+`","status":"admitted"}`)
	}

	report := `{"antt":"1","declarations":[` + strings.Join(decls, ",") + `]}`

	_, err := claims.Convert([]byte(report), "sha256:ab")
	if err != nil {
		return fmt.Errorf("convert: %w", err)
	}

	return nil
}

func TestConvertLimitsProperties(t *testing.T) {
	t.Parallel()

	names := make([]string, 0, claims.MaxProperties+1)
	for i := range claims.MaxProperties + 1 {
		names = append(names, strconv.Itoa(i))
	}

	err := convertNames(names[:claims.MaxProperties])
	if err != nil {
		t.Errorf("at the limit: %v", err)
	}

	err = convertNames(names)
	if !errors.Is(err, claims.ErrBad) {
		t.Errorf("over the limit: %v", err)
	}
}

func TestSourcePropertiesStopPastTheLimit(t *testing.T) {
	t.Parallel()

	var text strings.Builder

	_, _ = text.WriteString("pub fn f()\n")

	for range claims.MaxProperties {
		_, _ = text.WriteString(" requires { x }\n")
	}

	for idx := range 2 * claims.MaxProperties {
		_, _ = text.WriteString(" ensures { " + strconv.Itoa(idx) + " }\n")
	}

	dir := writeTree(t, map[string]string{libFile: text.String() + "{}"})

	got := claims.SourceProperties(dir, "demo", nil, nil)
	if len(got) != claims.MaxProperties+1 {
		t.Errorf("%d properties", len(got))
	}
}

func TestSourcePropertiesCountRepeatsOnce(t *testing.T) {
	t.Parallel()

	repeats := strings.Repeat("pub fn f() ensures { x } {}\n", claims.MaxProperties+1)
	dir := writeTree(t, map[string]string{libFile: repeats + "pub fn g() ensures { x } {}\n"})

	got := claims.SourceProperties(dir, "demo", nil, nil)
	if len(got) != 2 {
		t.Errorf("%d properties", len(got))
	}
}

func TestSourcePropertiesLongLemma(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"lemmas/A.antt": "pub long : x\n" + strings.Repeat("  y\n", 100_000) + "pub next : z\n",
	})

	got := claims.SourceProperties(dir, "demo", nil, nil)
	if len(got) != 2 || !strings.HasPrefix(got[0].Statement, "x y y") ||
		!strings.HasSuffix(got[0].Statement, "...") {
		t.Errorf("%d properties", len(got))
	}
}

func TestConvertLimitsBytes(t *testing.T) {
	t.Parallel()

	convert := func(hash string) ([]byte, error) {
		return claims.Convert([]byte(`{"antt":"1"}`), hash)
	}

	small, err := convert("a")
	if err != nil {
		t.Fatal(err)
	}

	longest := claims.MaxBytes - len(small) + 1

	out, err := convert(strings.Repeat("a", longest))
	if err != nil || len(out) != claims.MaxBytes {
		t.Errorf("at the limit: %d bytes, %v", len(out), err)
	}

	_, err = convert(strings.Repeat("a", longest+1))
	if !errors.Is(err, claims.ErrBad) {
		t.Errorf("over the limit: %v", err)
	}
}
