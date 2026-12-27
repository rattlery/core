package claims_test

import "testing"

func macroCrate(items string) string {
	return "#![total]\nmacro_rules! h { () => {} }\n" + items + "\npub fn host() {}\n"
}

func splitCrate(matcher, written, call string) string {
	return macroCrate("macro_rules! go { (" + matcher + ") => { " + written + " } }\n" + call)
}

func TestPackageSeesAForeignMacroBehindItsTokens(t *testing.T) {
	t.Parallel()

	body := func(before string) string {
		return "#![total]\n" + before + " extern crate dep;\npub fn host() { evil!(); }\n"
	}

	for name, source := range map[string]string{
		"an attribute between":  body("#[macro_use]\n#[allow(unused_imports)]"),
		"a doc between":         body("#[macro_use] /* a */ #[doc = \"]\"]\n// b\n"),
		"pub(crate)":            body("#[macro_use] pub(crate)"),
		"pub(in)":               body("#[macro_use] pub(in crate::a)"),
		"spaced":                body("# [ macro_use ] pub ( crate )"),
		"a list":                body("#[macro_use(evil)] #[allow(a)]"),
		"two on one":            body("#[allow(a)] #[macro_use] #[macro_use]"),
		"written by a macro":    macroCrate("macro_rules! m { () => { #[macro_use] extern crate dep; } }\nm!();"),
		"name and bang":         splitCrate("$n:ident $b:tt", "dep::$n $b ();", "go!(h !);"),
		"in a body":             splitCrate("$n:ident $b:tt", "dep::$n $b ();", "pub fn q() { go!(h !); }"),
		"a literal name":        splitCrate("$b:tt", "dep::h $b ();", "go!(!);"),
		"a tt for both":         splitCrate("$n:tt $b:tt", "$n $b ();", "go!(h !);"),
		"a repetition":          splitCrate("$($t:tt)*", "dep::h $($t)* ();", "go!(!);"),
		"all repeated":          splitCrate("$($t:tt)*", "$($t)* ();", "go!(dep::h !);"),
		"arguments":             splitCrate("$b:tt $a:tt", "dep::h $b $a;", "go!(! ());"),
		"a bang before a group": splitCrate("$g:tt", "dep::h ! $g;", "go!(());"),
		"a fragment called":     splitCrate("$assert:ident", "dep::$assert!();", "go!(evil);"),
		"a fragment as root":    splitCrate("$r:ident", "$r::h!();", "go!(dep);"),
		"a made dollar":         splitCrate("$d:tt $($n:tt)*", "$d::h $($n)* ();", "go!(dep !);"),
		"five segments":         macroCrate("dep::std::m::n::h!();"),
		"five from core":        macroCrate("dep::core::m::n::assert!();"),
		"nine segments":         macroCrate("dep :: self :: a::b::c::d::e::f::h!();"),
		"five in a body":        macroCrate("pub fn q() { dep::std::m::n::h!(); }"),
		"five in an argument":   macroCrate("pub fn q() { assert!(dep::std::m::n::h!()); }"),
		"five after a keyword":  macroCrate("pub fn q() { return ::dep::std::m::n::h!(); }"),
		"raw segment":           macroCrate("pub fn q() { dep::r#std::h!(); }"),
		"a raw derive":          macroCrate("#[derive(dep::r#std::Clone)]\npub struct S;"),
		"raw in an argument":    macroCrate("pub fn q() { assert!(dep::r#std::h!()); }"),
	} {
		if got := crateScope(t, "", source); got != unreadCode {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestPackageKeepsItsOwnMacroBehindItsTokens(t *testing.T) {
	t.Parallel()

	for name, source := range map[string]string{
		"its own module":  macroCrate("#[macro_use]\n#[allow(a)]\npub(crate) mod own {}"),
		"own long path":   macroCrate("pub fn q() { std::a::b::c::d::assert!(true); }"),
		"own crate path":  macroCrate("mod a { pub mod b { pub mod c { pub mod d {} } } }\ncrate::a::b::c::d::h!();"),
		"a negation":      splitCrate("$b:expr", "const _: bool = !$b;", "go!(true);"),
		"unequal":         splitCrate("$a:tt $b:tt", "const _: bool = $a != $b;", "go!(1 2);"),
		"an item's parts": splitCrate("$n:ident $t:ty", "pub struct $n($t);", "go!(A u8);"),
		"tt as a value":   splitCrate("$a:tt", "const _: u8 = $a;", "go!(1);"),
		"tt as a body":    splitCrate("$($t:tt)*", "const _: () = { $($t)* };", "go!();"),
		"tt in arguments": splitCrate("$($t:tt)*", "assert!($($t)*);", "go!(true);"),
		"a crate path call after fragments": splitCrate(
			"$($t:tt)*", "const _: () = { $($t)* }; $crate::h!();", "go!();",
		),
		"a crate path call": splitCrate("$($t:tt)*", "$crate::h!($($t)*);", "go!();"),
		"an internal rule":  splitCrate("@a $($t:tt)*", "go!(@a $($t)*);", "go!(@a);"),
		"defines a macro":   splitCrate("$n:ident", "macro_rules! $n { () => {} }", "go!(own);"),
	} {
		if got := crateScope(t, "", source); got != "" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestPackageSeesAForeignMacroInABody(t *testing.T) {
	t.Parallel()

	body := func(uses, call string) string {
		return "#![total]\n" + uses + "pub fn host() { " + call + " }\n"
	}

	for name, source := range map[string]string{
		"imported":   body("use dep::evil;\n", "evil!();"),
		"by path":    body("", "dep::evil!();"),
		"argument":   body("", "assert!(dep::evil!());"),
		"glob":       body("use dep::*;\n", "evil!();"),
		"macro_use":  body("#[macro_use]\nextern crate dep;\n", "evil!();"),
		"include":    body("", "include!(\"x.in\");"),
		"in a const": "#![total]\nconst _: () = { dep::evil!(); };\n",
	} {
		if got := crateScope(t, "", source); got != unreadCode {
			t.Errorf("%s: got %q", name, got)
		}
	}

	for name, source := range map[string]string{
		"a plain macro":  body("use dep::Thing;\n", "assert!(true);"),
		"an unknown one": body("use dep::Thing;\n", "proof!();"),
		"its own":        body("use dep::*;\nmacro_rules! own { () => {} }\n", "own!();"),
		"its own glob":   body("mod inner {}\nuse inner::*;\n", "proof!();"),
		"from the core":  body("", "core::ptr::addr_of!(x);"),
	} {
		if got := crateScope(t, "", source); got != "" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}
