package claims_test

import "testing"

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
