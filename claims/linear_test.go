package claims_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/internal/bounds"
)

const hugeSource = 1 << 20

func manyEnsures(count int) string {
	var out strings.Builder
	for idx := range count {
		_, _ = out.WriteString("ensures{" + strconv.Itoa(idx) + "}")
	}

	return out.String()
}

func FuzzBraceEnds(f *testing.F) {
	f.Add("{ 'a' 'b r#\"}\"# \"\\\"}\" } }")
	f.Add("{{ /* /* } */ /*/ } */ */ } // }\n '\\'' }")
	f.Add("{ r##\" \"# } \"## r\" } \" '{' 'é' }")

	f.Fuzz(func(t *testing.T, text string) {
		text = "{" + text
		closes := claims.BraceEnds(text)

		for pos := range len(text) {
			if text[pos] != '{' {
				continue
			}

			got, want := closes[pos+1], claims.RustGroupEnd(text, pos)
			if got != want && (want != -1 || got <= len(text)) {
				t.Fatalf("the brace at %d of %q ends at %d, not %d", pos, text, got, want)
			}
		}
	})
}

//nolint:paralleltest // the memory of other tests would count
func TestLongNameIsRefusedBeforeEncoding(t *testing.T) {
	dir := writeTree(t, map[string]string{
		rootBuild: demoBuild,
		libFile: "fn " + strings.Repeat("a", hugeSource/2) + "() " +
			manyEnsures(claims.MaxProperties/2) + "{}",
	})

	got, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	bounds.Check(t, hugeSource, func() { _, err = got.Unbuilt(fuzzHash) })

	if !errors.Is(err, claims.ErrBad) {
		t.Errorf("a long name on many properties gave %v", err)
	}
}

// A cost that grows with the square of these sources is far over the bounds.
//
//nolint:paralleltest // the memory of other tests would count
func TestSourceCostIsLinear(t *testing.T) {
	const (
		unclosed = "fn f(){x spec{})\n"
		comment  = "fn f(){x spec{} ghost{{-/*-}}}\n"
		lemma    = "pub a : b\n"
	)

	long := strings.Repeat("a", hugeSource/2)

	for name, files := range map[string]map[string]string{
		"bodies that all end at the end": {
			libFile: bounds.Grown(unclosed, hugeSource) + bounds.Grown("}", hugeSource/len(unclosed)),
		},
		"comments that all end at the end": {
			libFile: bounds.Grown(comment, hugeSource) + "ghost{{-\n" +
				strings.Repeat("*/ }}}", hugeSource/len(comment)) + "-}}",
		},
		"one long module line": {
			lemmaFile: "module (" + strings.Repeat("a ", hugeSource/4) + ": X) where\n" + bounds.Grown(lemma, hugeSource/2),
		},
		"one long function name": {
			libFile: "fn " + long + "() " + manyEnsures(hugeSource/len("ensures{a}")) + "{}",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, files)
			bounds.Check(t, hugeSource, func() { claims.SourceProperties(dir, "demo", nil, nil) })
		})
	}
}

//nolint:paralleltest // the memory of other tests would count
func TestLongAxiomsCostIsLinear(t *testing.T) {
	axioms := []string{strings.Repeat("a", hugeSource/2)}

	for name, code := range map[string]string{
		"one function repeated": bounds.Grown("fn a()ensures{x}{}\n", hugeSource/2),
		"trait functions":       "trait T{" + bounds.Grown("fn a();fn b()ensures{y};", hugeSource/2) + "}",
		"many claims of two scopes": "fn f() " + manyEnsures(claims.MaxProperties/2) + "{}trait T{fn g()" +
			manyEnsures(claims.MaxProperties/2) + ";}",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{libFile: code})
			bounds.Check(
				t,
				hugeSource,
				func() { claims.SourceProperties(dir, "demo", axioms, nil) },
			)
		})
	}
}

// Compares two sizes, so a busy machine slows both.
//
//nolint:paralleltest // the load of other tests would count
func TestSharedTextCostIsLinear(t *testing.T) {
	const (
		growth = 8
		most   = 3 * growth
	)

	for name, file := range map[string]func(size int) string{
		"derives that no item ends": func(size int) string {
			return bounds.Grown("#[derive()]", size/2) + bounds.Grown("struct A ", 4*size)
		},
		"one name in what every ensures says": func(size int) string {
			return "fn " + strings.Repeat("a", 4*size) + "() " +
				manyEnsures(claims.MaxProperties*size/hugeSource+1) + "{}"
		},
	} {
		t.Run(name, func(t *testing.T) {
			took := func(size int) time.Duration {
				dir := writeTree(t, map[string]string{libFile: file(size)})
				start := time.Now()

				claims.SourceProperties(dir, "demo", nil, nil)

				return time.Since(start)
			}

			small := min(took(hugeSource/growth), took(hugeSource/growth), took(hugeSource/growth))

			if large := took(hugeSource); large > most*small {
				t.Errorf("%d times the text took %v, over %d times %v", growth, large, most, small)
			}
		})
	}
}
