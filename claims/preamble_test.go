package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	marked = "crate total"
	mark   = "\xef\xbb\xbf"
)

func claimLines(t *testing.T, source map[string]string) []string {
	t.Helper()

	bundle, err := claims.Package(files(t, source))
	if err != nil {
		t.Fatal(err)
	}

	out := make([]string, 0, len(bundle.Properties))
	for _, prop := range bundle.Properties {
		out = append(out, prop.Name+" "+prop.Scope)
	}

	return out
}

func rustRoot(source string) map[string]string {
	return map[string]string{aBuild: featured(""), "a/src/lib.rs": source}
}

func TestPackageReadsNoShebangLineOfARustFile(t *testing.T) {
	t.Parallel()

	for name, source := range map[string]string{
		"a mark on the line":      "#!x #![total]\npub fn spin() {}\n",
		"after a byte order mark": mark + "#!x #![total]\npub fn spin() {}\n",
		"a function on the line":  "#!x #![total] pub fn sorted() ensures { true } {}\n",
		"a comment to nothing":    "#! /* c */ x #![total]\n",
	} {
		got := claimLines(t, rustRoot(source))
		if slices.Contains(got, marked+" ") || slices.Contains(got, "sorted ") {
			t.Errorf("%s: got %q", name, got)
		}
	}

	for name, source := range map[string]string{
		"an attribute":         "#![total]\npub fn host() {}\n",
		"a spaced attribute":   "#! [total]\npub fn host() {}\n",
		"after a comment":      "#! // c\n/* d */ [total]\npub fn host() {}\n",
		"a shebang, then that": "#!/usr/bin/env rattle\n#![total]\npub fn host() {}\n",
	} {
		if got := claimLines(t, rustRoot(source)); !slices.Contains(got, marked+" ") {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestPackageSkipsThePreambleOfARustFile(t *testing.T) {
	t.Parallel()

	const hidden = "#!x /*\nmod b;\n// */\n"

	below := func(file, source string) map[string]string {
		return map[string]string{
			aBuild: featured(""), aSource: "#![total]\nmod a;\n", file: source,
			"a/src/a/b.rt": "#[partial]\npub fn spin() {}\n",
		}
	}

	for name, source := range map[string]map[string]string{
		"a comment":    below("a/src/a.rs", hidden),
		"a raw string": below("a/src/a.rs", "#!x r#\"\nmod b;\n// \"#\n"),
		"with a mark":  below("a/src/a.rs", mark+hidden),
		"in a folder":  below("a/src/a/mod.rs", hidden),
		"no preamble":  below("a/src/a.rs", "mod b;\n"),
	} {
		got := claimLines(t, source)
		if !slices.Contains(got, marked+" except 1 function marked partial") {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestPackageKnowsWhoOwnsAMacroName(t *testing.T) {
	t.Parallel()

	crate := func(items string) string {
		return "#![total]\nmacro_rules! h { () => {} }\n" + items + "\npub fn host() {}\n"
	}
	handOn := "macro_rules! go { ($n:ident $b:tt) => { $n $b (); } }\n"

	for name, source := range map[string]string{
		"a raw keyword":           crate("dep::r#try!();"),
		"a raw keyword in a body": crate("pub fn q() { dep::r#match!(); }"),
		"an alias in a body":      crate("use dep as m;\npub fn q() { crate::m::w!(); }"),
		"an alias through self":   crate("use dep as m;\npub fn q() { self::m::h!(); }"),
		"an alias of an alias": crate(
			"use dep as m;\nuse crate::m as k;\npub fn q() { crate::k::w!(); }",
		),
		"an alias in a module": crate(
			"mod a { pub use dep as m; }\npub fn q() { crate::a::m::w!(); }",
		),
		"include renamed": crate("use core::include as assert;\nassert!(\"extra.rs\");"),
		"include renamed in a group": crate(
			"use core::{include as vec};\npub fn q() { vec!(\"x\"); }",
		),
		"include as a new name":     crate("use core::include as w;\npub fn q() { w!(\"x\"); }"),
		"a glob beyond the prelude": crate("use dep::*;\npub fn q() { pin!(); }"),
		"a bang passed by a macro": crate(
			handOn + "macro_rules! on { () => { go!(h !); } }\non!();",
		),
		"a bang passed in a plain call": crate(handOn + "pub fn q() { assert!(go!(h !)); }"),
	} {
		if got := crateScope(t, "", source); got != unreadCode {
			t.Errorf("%s: got %q", name, got)
		}
	}

	for name, source := range map[string]string{
		"an own raw keyword":            crate("macro_rules! r#try { () => {} }\nr#try!();"),
		"a negation in a head":          crate("pub fn q(x: bool) { if !(x) {} }"),
		"an own module in a body":       crate("mod m {}\npub fn q() { crate::m::h!(); }"),
		"an own module beside an alias": crate("use dep as n;\nmod m {}\ncrate::m::h!();"),
		"a standard rename": crate(
			"use std::assert as check;\npub fn q() { check!(true); }",
		),
		"a trait as nothing": crate("use core::fmt::Write as _;"),
		"a plain for a plain": crate(
			"use std::assert_eq as assert;\npub fn q() { assert!(1, 1); }",
		),
		"a glob and the prelude": crate(
			"use dep::*;\nthread_local!();\npub fn q() { vec!(); }",
		),
		"a glob of core":         crate("use core::ptr::*;\npub fn q() { addr_of!(1); }"),
		"fragments with no bang": crate(handOn + "go!(a b);"),
		"a tt muncher": crate("macro_rules! go { (@s $n:tt $($r:tt)*) => " +
			"{ go!(@t $n $($r)*) }; (@t $($r:tt)*) => {}; }\ngo!(@s a b);"),
		"a bang in a plain call": crate(handOn + "pub fn q(x: bool) { assert!(!x); }"),
	} {
		if got := crateScope(t, "", source); got != "" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}
