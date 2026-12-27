package claims_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

func featured(attrs string) string {
	return rulesLoad + `rattle_library(name = "a", ` + attrs + ")\n"
}

func featureFunc(name string) string {
	return "pub fn " + name + "() -> u8 ensures { result ≡ 1 } { 1 }\n"
}

func featureTree(build string) map[string]string {
	const weak = `feature = "weak"`

	return map[string]string{
		aBuild: build,
		aSource: "#![total]\nmod inner;\nmod whole;\n" +
			"#[cfg_attr(" + weak + ", partial)]\n" + featureFunc("marked") +
			"#[cfg_attr(" + weak + ", cfg(any()))]\n" + featureFunc("off") +
			"#[total]\n#[cfg_attr(" + weak + ", inline)]\n" + featureFunc("inlined") +
			"#[cfg_attr(not(" + weak + "), inline)]\n" + featureFunc("otherwise") +
			"#[cfg(" + weak + ")]\n" + featureFunc("gated") +
			"#[cfg(not(" + weak + "))]\n" + featureFunc("ungated") +
			"#[cfg_attr(" + weak + ", cfg(any()))]\nmod dropped;\n" +
			featureFunc("plain"),
		"a/src/inner.rt":   "#![cfg_attr(" + weak + ", cfg(any()))]\n" + featureFunc("within"),
		"a/src/whole.rt":   featureFunc("beside"),
		"a/src/dropped.rt": featureFunc("gone"),
	}
}

type featureRead struct {
	scope string
	names []string
}

func featureNames(t *testing.T, build string) featureRead {
	t.Helper()

	bundle, err := claims.Package(files(t, featureTree(build)))
	if err != nil {
		t.Fatal(err)
	}

	names, scope := make([]string, 0, len(bundle.Properties)), ""

	for _, prop := range bundle.Properties {
		name, _, _ := strings.Cut(prop.Name, ":")
		names = append(names, name)

		if strings.HasPrefix(prop.Name, "crate") {
			scope = prop.Scope
		}
	}

	slices.Sort(names)

	return featureRead{scope: scope, names: slices.Compact(names)}
}

func TestPackageDropsWhatAFeatureMayChange(t *testing.T) {
	t.Parallel()

	without := featureNames(t, featured(`crate_features = []`)).names
	for _, want := range []string{"marked", "off", "inlined", "within"} {
		if !slices.Contains(without, want) {
			t.Errorf("without features %s is not claimed: %v", want, without)
		}
	}

	got := featureNames(t, featured(`crate_features = ["weak"]`))

	scope, with := got.scope, got.names
	for _, lost := range []string{
		"marked", "off", "inlined", "otherwise", "gated", "ungated", "within", "gone",
	} {
		if slices.Contains(with, lost) {
			t.Errorf("%s is claimed: %v", lost, with)
		}
	}

	for _, want := range []string{"plain", "beside", "crate total"} {
		if !slices.Contains(with, want) {
			t.Errorf("%s is not claimed: %v", want, with)
		}
	}

	if !strings.Contains(scope, "code that is not read") {
		t.Errorf("scope %q", scope)
	}
}

func TestPackageSeesAForeignMacroUnderAFeature(t *testing.T) {
	t.Parallel()

	for _, attr := range []string{
		`#[cfg(feature = "weak")]`, `#[cfg_attr(feature = "weak", allow(unused))]`,
	} {
		bundle, err := claims.Package(files(t, map[string]string{
			aBuild: featured(`crate_features = ["weak"]`),
			aSource: "#![total]\n" + attr + "\nuse other::vec;\nimpl S {\n    vec! {}\n}\n" +
				featureFunc("plain"),
		}))
		if err != nil {
			t.Fatal(err)
		}

		if !slices.ContainsFunc(bundle.Properties, func(prop claims.Property) bool {
			return strings.Contains(prop.Scope, "code that is not read")
		}) {
			t.Errorf("%s: %+v", attr, bundle.Properties)
		}
	}
}

func TestBazelDropsWhatAFeatureMayChange(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"BUILD.bazel": featured(`crate_features = ["weak"]`),
		libFile: "#[cfg_attr(feature = \"weak\", partial)]\n" + featureFunc("marked") +
			featureFunc("plain"),
	})

	plan, err := claims.Bazel(dir)
	if err != nil {
		t.Fatal(err)
	}

	if slices.ContainsFunc(plan.Properties, func(prop claims.Property) bool {
		return strings.HasPrefix(prop.Name, "marked")
	}) {
		t.Errorf("%+v", plan.Properties)
	}
}

func TestPackageTakesOnlyPlainFeatures(t *testing.T) {
	t.Parallel()

	for attrs, taken := range map[string]bool{
		`crate_features = ["weak", "std"]`:                   true,
		`crate_features = "weak"`:                            false,
		`crate_features = True`:                              false,
		`crate_features = select({})`:                        false,
		`crate_features = ["weak"] + select({})`:             false,
		`crate_features = [select({})]`:                      false,
		`crate_features = glob(["src/**"])`:                  false,
		`crate_features = WEAK`:                              false,
		`crate_features = features()`:                        false,
		`crate_features = ["weak"], rustc_flags = ["--cfg"]`: false,
	} {
		_, err := claims.Package(files(t, map[string]string{
			aBuild:  featured(attrs),
			aSource: source,
		}))
		if taken && err != nil || !taken && !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%s: %v", attrs, err)
		}
	}
}

func TestPackageTakesATestThatRepeatsTheFeatures(t *testing.T) {
	t.Parallel()

	for args, taken := range map[string]bool{
		`crate_features = ["weak"]`:   true,
		`crate_features = ["other"]`:  false,
		`crate_features = []`:         false,
		`crate_features = select({})`: false,
	} {
		_, err := claims.Package(files(t, map[string]string{
			aBuild: featured(`crate_features = ["weak"]`) +
				`rattle_test(name = "t", crate = ":a", ` + args + ")\n",
			aSource: source,
		}))
		if taken != (err == nil) {
			t.Errorf("%s: %v", args, err)
		}
	}
}

func TestPackageSeesAForeignMacroUnderAConfiguration(t *testing.T) {
	t.Parallel()

	for _, attr := range []string{"#[cfg(unix)]", "#[cfg_attr(unix, allow(unused))]"} {
		bundle, err := claims.Package(files(t, map[string]string{
			aBuild: featured(""),
			aSource: "#![total]\n" + attr + "\nuse other::vec;\nimpl S {\n    vec! {}\n}\n" +
				featureFunc("plain"),
		}))
		if err != nil {
			t.Fatal(err)
		}

		if !slices.ContainsFunc(bundle.Properties, func(prop claims.Property) bool {
			return strings.Contains(prop.Scope, "code that is not read")
		}) {
			t.Errorf("%s: %+v", attr, bundle.Properties)
		}
	}
}
