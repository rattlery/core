package claims_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	flt       = " fn fermat() ensures {FLT} {} "
	testItem  = "#[cfg(test)]\n"
	named     = "fermat"
	markTotal = "total"
	proof     = "pub fermat : FLT\n"
)

func readOne(t *testing.T, name, text string) []claims.Property {
	t.Helper()

	tree := map[string]string{libFile: "\n"}
	tree[name] = text

	return claims.SourceProperties(writeTree(t, tree), "demo", nil, nil)
}

func namesOf(props []claims.Property) []string {
	names := make([]string, 0, len(props))
	for _, prop := range props {
		names = append(names, prop.Name)
	}

	slices.Sort(names)

	return names
}

func wantNames(t *testing.T, texts map[string]string, want ...string) {
	t.Helper()

	for name, text := range texts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := namesOf(readOne(t, libFile, text))
			if !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v\n%s", got, want, text)
			}
		})
	}
}

func TestTestCodeBehindALevelBound(t *testing.T) {
	t.Parallel()

	after := "\nfn g() ensures {G} {}\n"

	wantNames(t, map[string]string{
		"number":  testItem + "fn a<level l>() where l >= { 1 } {" + flt + "}" + after,
		"sum":     testItem + "fn a<level m, level l>() where l >= { m + 1 } {" + flt + "}" + after,
		"bare":    testItem + "fn a<level m, level l>() where l >= m + 1 {" + flt + "}" + after,
		"other":   testItem + "fn a<level m, level l>() where l >= m {" + flt + "}" + after,
		"nested":  testItem + "fn a<level m, level l>() where l >= { { m } + { 1 } } {" + flt + "}" + after,
		"max":     testItem + "fn a<level m, level l>() where l >= max(m, 2) + 1 {" + flt + "}" + after,
		"several": testItem + "fn a<level m, level l>() where l >= { 1 }, m >= { 2 }, {" + flt + "}" + after,
		"types":   testItem + "fn a<level l, T>() where T: Into<A<u8>>, l >= { 1 } {" + flt + "}" + after,
		"trait":   testItem + "trait A<level l> where l >= { 1 } {" + flt + "}" + after,
		"impl":    testItem + "impl<level l> A<l> where l >= { 1 } {" + flt + "}" + after,
		"logic":   testItem + "fn a<T>() where logic spec {" + flt + "}" + after,
		"clause":  testItem + "fn a<level l>() where l >= { 1 } ensures { X } {" + flt + "}" + after,
	}, "g")
}

func TestLevelNamedLikeAClause(t *testing.T) {
	t.Parallel()

	texts := map[string]string{}

	for _, word := range []string{"always", "spec", "canceled", "total_if", "panics_only_if"} {
		head := "fn a<level " + word + ", level l>() where l >= "
		texts[word] = head + word + " { /*" + flt + "*/ }\nfn g() ensures {G} {}\n"
		texts[word+" in a sum"] = head + "1 + " + word + " { /*" + flt + "*/ }\nfn g() ensures {G} {}\n"
		texts[word+" as logic"] = "fn a() where logic " + word + " { /*" + flt +
			"*/ }\nfn g() ensures {G} {}\n"
	}

	wantNames(t, texts, "g")
}

func TestClauseBehindALevelBound(t *testing.T) {
	t.Parallel()

	wantNames(t, map[string]string{
		"number":  "fn g<level l>() where l >= 1 ensures {G} { }\n",
		"name":    "fn g<level l, level m>() where l >= m ensures {G} { }\n",
		"block":   "fn g<level l>() where l >= { 1 } ensures {G} { }\n",
		"spec":    "fn g<level l, level m>() where l >= m spec { -- }\n } ensures {G} { }\n",
		"generic": "fn g<T: A<B>= C>() ensures {G} { }\n",
		"after":   "fn a<level l>() where l >= { 1 } { let b = 1 >= 2; }\nfn g() ensures {G} {}\n",
		"code":    "fn a(l: u8) { if l >= 1 || l < 2 { } }\nfn g() ensures {G} {}\n",
	}, "g")
}

func TestUnreadableLevelLeavesOut(t *testing.T) {
	t.Parallel()

	wantNames(t, map[string]string{
		"compare": "fn a<level l>() where l >= 1 < 2 {" + flt + "}\n",
		"if":      "fn a<level l>() where l >= if b { 1 } else { 2 } {" + flt + "}\n",
		"path":    "fn a<level l>() where l >= A::B {" + flt + "}\n",
	})
}

func TestItemBehindTestOnlyCode(t *testing.T) {
	t.Parallel()

	texts := map[string]string{}

	for name, item := range map[string]string{
		"macro call":      "proptest! {}",
		"macro path":      "proptest::proptest! {}",
		"long path":       "a::b::c! { fn x() {} }",
		"rooted path":     "::a::b! {}",
		"crate path":      "crate::m! {}",
		"macro parens":    "a::b!();",
		"asm macro":       "asm! {}",
		"asm function":    "asm fn x() {}",
		"const function":  "const fn x() {}",
		"final function":  "final fn x() {}",
		"visible":         "pub(crate) unsafe fn x() {}",
		"macro in a type": "fn x() -> m! { u8 } { }",
		"macro in a head": "impl m! { u8 } { }",
		"const item":      "const X: A = A { b: 1 };",
		"bound":           "fn x<level l>() where l >= { 1 } { }",
	} {
		texts[name] = testItem + item + "\n\nfn g() ensures {G} {}\n"
	}

	wantNames(t, texts, "g")
}

func TestTestOnlyStatementHidesItsBody(t *testing.T) {
	t.Parallel()

	texts := map[string]string{}

	for name, statement := range map[string]string{
		"while":       "while { c } {" + flt + "}",
		"match":       "match { x } { _ => {" + flt + "} }",
		"if":          "if unsafe { c } {" + flt + "}",
		"else":        "if c { } else {" + flt + "}",
		"if let":      "if let S { a } = x {" + flt + "}",
		"for":         "for S { a } in e {" + flt + "}",
		"label":       "'a: while { c } {" + flt + "}",
		"type macro":  "fn x() -> m! { u8 } {" + flt + "}",
		"macro bound": "impl m! { u8 } {" + flt + "}",
	} {
		texts[name] = "fn a() {\n" + testItem + statement + "\n}\nfn g() ensures {G} {}\n"
	}

	wantNames(t, texts, "g")
}

func TestLemmaBelowAModPremise(t *testing.T) {
	t.Parallel()

	for name, head := range map[string]string{
		"plain":          "mod L (no : ⊥) where\n",
		"public":         "pub mod L (no : ⊥) where\n",
		"module":         "module L (no : ⊥) where\n",
		"level first":    "mod L {l} (no : ⊥) where\n",
		"below use":      "use base\nmod L (no : ⊥) where\n",
		"below mod":      "mod A\nmod L (no : ⊥) where\n",
		"split":          "mod L\n  (no : ⊥)\n  where\n",
		"split unevenly": "mod L (\nno : ⊥\n) where\n",
		"comment":        "mod L -- where\n  {- where -} (no : ⊥)\n\n  where\n",
		"instance":       "mod L ⦃no : ⊥⦄ where\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, prop := range readOne(t, lemmaFile, head+"\n"+proof) {
				if !strings.Contains(prop.Statement, "no : ⊥") ||
					!strings.HasSuffix(prop.Statement, "\nFLT") {
					t.Fatalf("the premise is not shown: %+v", prop)
				}
			}
		})
	}
}

func TestModWithoutAPremise(t *testing.T) {
	t.Parallel()

	for name, head := range map[string]string{
		"child": "mod L\nmod M\n",
		"level": "mod L {l} where\n",
		"block": "mod L (no : ⊥) where\n  pub inner : ⊥\n  inner = no\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			props := readOne(t, lemmaFile, head+proof)
			if len(props) != 1 || props[0].Statement != "FLT" {
				t.Fatalf("got %+v", props)
			}
		})
	}
}

func TestLemmaNames(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, want string }{
		"colon":        {"pub fermat:FLT : ⊤\n", "fermat:FLT"},
		"colon split":  {"pub fermat:FLT\n  : ⊤\n", ""},
		"colon abbrev": {"pub abbrev fermat:FLT : ⊤\n", "fermat:FLT"},
		"colon stuck":  {"pub fermat: ⊤\n", ""},
		"level":        {"pub fermat {l m} : ⊤\n", named},
		"levels close": {"pub fermat{l} : ⊤\n", named},
		"no space":     {"pub fermat :(⊤)\n", named},
		"word":         {"pub fermat :x : ⊤\n", ""},
		"brackets":     {"pub a[b] : ⊤\n", "a[b]"},
		"escaped":      {"pub «a : b» : ⊤\n", "«a : b»"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := strings.Join(namesOf(readOne(t, lemmaFile, test.text)), " ")
			if got != test.want {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestMarkNamesItsPremise(t *testing.T) {
	t.Parallel()

	long := "requires { " + strings.Repeat("b ≢ 0 ", 40) + "}"

	for name, test := range map[string]struct{ mark, premise, says, statement string }{
		"none": {markTotal, "", "Never panics and always ends", "#[total]"},
		"requires": {
			markTotal, "requires { b ≢ 0 -- not zero\n }",
			"Never panics and always ends, when b ≢ 0", "requires { b ≢ 0",
		},
		"two": {
			"never_panics", "requires { b ≢ 0 } requires { a ≡ 1 }",
			"Never panics, when b ≢ 0 and a ≡ 1", "requires { a ≡ 1 }",
		},
		"ghost": {
			markTotal, "ghost no: { ⊥ }", "Never panics and always ends, when no: ⊥", "ghost no: { ⊥ }",
		},
		"long": {
			markTotal, long, "Never panics and always ends, when all that it requires holds", "b ≢ 0 b ≢ 0",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			props := readOne(t, libFile, "#["+test.mark+"]\nfn part(a: u32, b: u32) -> u32 "+
				test.premise+" { a / b }\n")
			if len(props) != 1 || props[0].Says != test.says ||
				!strings.HasPrefix(props[0].Statement, "#["+test.mark+"]") ||
				!strings.Contains(props[0].Statement, test.statement) {
				t.Fatalf("got %+v", props)
			}
		})
	}
}

func TestCrateMarkNamesPremises(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, want string }{
		"none":  {"fn a() { }\n", ""},
		"one":   {"fn a() requires { X } { }\n", "only under what they require for 1 function"},
		"two":   {"fn a() requires { X } { }\nfn b() ghost n: { ℕ } { }\n", "for 2 functions"},
		"rules": {"macro_rules! m { () => { fn a() requires { X } { } } }\n", "functions that macros write"},
		"unit":  {"#[test]\nfn a() requires { X } { }\n", ""},
		"trait": {"trait T { fn a() requires { X }; }\n", "for 1 function"},
		"test":  {testItem + "fn a() requires { X } { }\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, prop := range readOne(t, libFile, "#![total]\n"+test.text) {
				if strings.Contains(prop.Name, "total") &&
					(prop.Scope == "") == (test.want == "") && strings.Contains(prop.Scope, test.want) {
					return
				}
			}

			t.Fatalf("got %+v", readOne(t, libFile, "#![total]\n"+test.text))
		})
	}
}

const (
	bounded = "only where the methods of type bounds do the same"
	polled  = "an async fn ends each poll, but may never be ready"
)

// scopeOf gives the scope of one claim of a file.
func scopeOf(t *testing.T, text, name string) string {
	t.Helper()

	for _, prop := range readOne(t, libFile, text) {
		if prop.Name == name {
			return prop.Scope
		}
	}

	t.Fatalf("no claim %s in %s", name, text)

	return ""
}

func TestMarkNamesTypeBounds(t *testing.T) {
	t.Parallel()

	inherited := "for every implementation of the trait; " +
		"only where the methods of the trait and its supertraits do the same"

	for name, test := range map[string]struct{ text, want string }{
		"direct":      {"#[total] fn f<F: Fn(u8) -> bool>(g: F) { }", bounded},
		"where":       {"#[total] fn f<F>(g: F) where F: Fn(u8) -> bool { }", bounded},
		"for":         {"#[total] fn f<T>(g: T) where T: for<'a> Fn(&'a u8) { }", bounded},
		"projection":  {"#[total] fn f<T>(g: T) where <T as A>::B: Ord { }", bounded},
		"argument":    {"#[total] fn f(g: impl Fn(u8) -> bool) { }", bounded},
		"nested":      {"#[total] fn f<'a>(g: &'a [Option<impl Ord>]) { }", bounded},
		"after send":  {"#[total] fn f<T: ?Sized + Send + Ord>(g: &T) { }", bounded},
		"second":      {"#[total] fn f<'a, const N: usize, T: Ord>(g: &'a T) { }", bounded},
		"impl":        {"impl<T: Ord> S<T> { #[total] fn f(&self) { } }", bounded},
		"impl where":  {"impl<T> S<T> where T: Ord { #[total] fn f(&self) { } }", bounded},
		"impl const":  {"impl<T: Ord> S<{ 1 }, T> { #[total] fn f(&self) { } }", bounded},
		"second item": {"impl<T: Ord> S<T> { fn a() { } #[total] fn f(&self) { } }", bounded},
		"never":       {"#[total] #[never_panics] fn f<T: Ord>(a: T) { }", bounded},
		"default":     {"trait T { #[total] fn f(&self) { } }", inherited},
		"required":    {"trait T { #[total] fn f(&self); }", "for every implementation of the trait"},

		"unmarked":     {"#[total] fn f(a: u8) { }", ""},
		"unbound":      {"#[total] fn f<T>(a: T) -> T { a }", ""},
		"const":        {"#[total] fn f<const N: usize>(a: [u8; N]) { }", ""},
		"lifetimes":    {"#[total] fn f<'a, 'b: 'a, T: 'a>(a: &'a T) -> Foo { }", ""},
		"where life":   {"#[total] fn f<T>(a: T) where T: 'static ensures name { X } { }", ""},
		"markers":      {"#[total] fn f<T: ?Sized + Send + Sync>(a: &T) -> Foo { }", ""},
		"marker arg":   {"#[total] fn f(a: impl Send, b: Foo) { }", ""},
		"result":       {"#[total] fn f(a: u8) -> impl Ord { a }", ""},
		"result tuple": {"#[total] fn f(a: u8) -> (impl Ord, u8) { a }", ""},
		"ghost":        {"#[total] fn f(a: u8) ghost n: { ℕ } { }", ""},
		"leveled":      {"#[total] fn f<level l>(a: u8) where l >= 1 { }", ""},
		"body":         {"#[total] fn f(a: u8) { let b: Foo = g::<Bar>(a); }", ""},
		"beside":       {"impl<T: Ord> S<T> { } #[total] fn f() { }", ""},
		"behind":       {"fn a<T: Ord>(b: T) { } #[total] fn f() { }", ""},
		"after life":   {"struct A<T> where T: 'static { b: T } #[total] fn f(a: u8) { }", ""},
		"inside":       {"impl<T: Ord> S<T> { fn a() { #[total] fn f() { } } }", ""},
		"impl plain":   {"impl<'a, T: 'a> S<'a, T> for Foo { #[total] fn f(&self) { } }", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := scopeOf(t, test.text, "f total"); got != test.want {
				t.Fatalf("scope %q, want %q", got, test.want)
			}
		})
	}
}

func TestOnlyMarksNameTypeBounds(t *testing.T) {
	t.Parallel()

	text := "#[never_panics] fn f<T: Ord>(a: T) ensures { X } { }"
	if got := scopeOf(t, text, "f never_panics"); got != bounded {
		t.Fatalf("scope %q", got)
	}

	if got := scopeOf(t, text, "f"); got != "" {
		t.Fatalf("scope %q", got)
	}
}

func TestCrateMarkNamesTypeBounds(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, total, never string }{
		"function":  {"fn f<T: Ord>(a: T) { }", bounded, bounded},
		"method":    {"impl<T: Ord> S<T> { fn f(&self) { } }", bounded, bounded},
		"default":   {"trait T { fn f(&self) { } }", bounded, bounded},
		"derive":    {"#[derive(Clone)] pub struct S<'a, T>(&'a T);", bounded, bounded},
		"rules":     {"macro_rules! m { () => { fn f<T: Ord>(a: T) { } } }", bounded, bounded},
		"partial":   {"#[partial] fn f<T: Ord>(a: T) { }", "except 1 function marked partial", bounded},
		"async":     {"async fn f() { }", polled, ""},
		"unmarked":  {"fn f<T>(a: T) { }", "", ""},
		"required":  {"trait T { fn f(&self); }", "", ""},
		"derived":   {"#[derive(Clone)] pub struct S<'a, const N: usize>(&'a u8);", "", ""},
		"no derive": {"pub struct S<T>(T);", "", ""},
		"unit":      {"#[test] fn f<T: Ord>(a: T) { }", "", ""},
		"tests":     {testItem + "mod tests { fn f<T: Ord>(a: T) { } }", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			text := "#![total]\n#![never_panics]\n" + test.text
			if got := scopeOf(t, text, "crate total"); got != test.total {
				t.Errorf("total: scope %q, want %q", got, test.total)
			}

			if got := scopeOf(t, text, "crate never_panics"); got != test.never {
				t.Errorf("never_panics: scope %q, want %q", got, test.never)
			}
		})
	}
}

func TestAsyncMarkNamesItsPolls(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		"#[total] async fn f() { }":                           polled,
		"#[total] pub async unsafe fn f() { }":                polled,
		"#[total] async fn f<T: Ord>(a: T) { }":               bounded + "; " + polled,
		"async fn a() { } #[total] fn f() { async { g() }; }": "",
	} {
		if got := scopeOf(t, text, "f total"); got != want {
			t.Errorf("%s: scope %q, want %q", text, got, want)
		}
	}
}

func TestAssemblyNamesItsProcessor(t *testing.T) {
	t.Parallel()

	for processor, want := range map[string]string{
		"\"x86-64-v3\" ":         "only on x86-64-v3 processors",
		"\"x86-64-v4+vbmi2\" ":   "only on x86-64-v4+vbmi2 processors",
		"\"x86-64-v3\" /* a */ ": "only on x86-64-v3 processors",
		"\"a b\" ":               "only on the processor that it names",
	} {
		text := "#[total] asm fn f(a: u64) -> u64 ensures { FLT } for " + processor + "{ specs.in_avx2 } { a }"
		for _, name := range []string{"f", "f total"} {
			if got := scopeOf(t, text, name); got != want {
				t.Errorf("%s: scope %q, want %q", processor, got, want)
			}
		}
	}
}
