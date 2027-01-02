package cargolist

import (
	"path"
	"slices"
	"strings"
)

// What the zip leaves out is checked against the signed files: the sources a library has, the rule that builds it
// and what @rattle is.
const (
	checkRules   = "@rattle//bazel:rules.bzl"
	checkRepo    = "rattle"
	checkInclude = "include"
	checkDep     = "bazel_dep"
	checkDeepest = 128
)

func checkIgnored(data []byte) func(string) bool {
	var ignored []string

	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && line[0] != '#' {
			ignored = append(ignored, path.Clean(line)+"/")
		}
	}

	return func(folder string) bool {
		return slices.ContainsFunc(ignored, func(one string) bool {
			return strings.HasPrefix(folder+"/", one)
		})
	}
}

// The signed files of a library that the rule takes when an attribute is left out.
func checkTaken(folder, key string, signed map[string][]byte) []string {
	inside := ""
	if folder != "." {
		inside = folder + "/"
	}

	tops := map[string][]string{
		keySources: {"src"},
		dirSpecs:   {"specs", "lemmas"},
		dirProofs:  {"proofs"},
	}
	out := []string{}

	for name := range signed {
		rel, isInside := strings.CutPrefix(name, inside)
		top, _, deeper := strings.Cut(rel, "/")

		if isInside && deeper && slices.Contains(tops[key], top) &&
			(key == keySources || strings.HasSuffix(rel, ".antt")) {
			out = append(out, rel)
		}
	}

	slices.Sort(out)

	return out
}

func checkRoot(folder string, signed map[string][]byte) (string, error) {
	var roots []string

	for _, root := range []string{"src/lib.rs", "src/lib.rt"} {
		if signed[path.Join(folder, root)] != nil {
			roots = append(roots, root)
		}
	}

	if len(roots) != 1 {
		return "", fault("the library in %s has no one root", folder)
	}

	return roots[0], nil
}

func checkLayout(folder string, body []string, signed map[string][]byte) error {
	root, err := checkRoot(folder, signed)
	if err != nil {
		return err
	}

	for _, argument := range body {
		set, err := argumentValue(argument)
		if err != nil {
			return err
		}

		switch set.key {
		case keyRoot:
			if set.value != root && set.value != ":"+root {
				return fault("the library in %s has another root", folder)
			}
		case keySources, dirSpecs, dirProofs:
			if !sameList(set.value, checkTaken(folder, set.key, signed)) {
				return fault("the library in %s has other %s", folder, set.key)
			}
		default:
		}
	}

	return nil
}

func sameList(value any, want []string) bool {
	list, isList := value.([]any)
	if !isList || len(list) != len(want) {
		return false
	}

	got := make([]string, len(list))
	for index, one := range list {
		text, isText := one.(string)
		if !isText {
			return false
		}

		got[index] = text
	}

	slices.Sort(got)

	return slices.Equal(got, want)
}

// The place after the name that starts here, or start when none does.
func nameEnd(code string, start int) int {
	end := start
	for end < len(code) && (code[end] == '_' || code[end] >= '0' && code[end] <= '9' ||
		code[end]|' ' >= 'a' && code[end]|' ' <= 'z') {
		end++
	}

	return end
}

// The arguments of a call are read up to its end, so the depth is bounded before any is.
func tooDeep(code string) bool {
	depth := 0

	for pos := 0; pos < len(code); pos++ {
		switch code[pos] {
		case '"', '\'':
			pos = quoteEnd(code, pos) - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth = max(depth-1, 0)
		default:
		}

		if depth > checkDeepest {
			return true
		}
	}

	return false
}

// Gives every name outside the texts, with the arguments when it is called.
func eachName(text string, visit func(name string, called bool, arguments []string) error) error {
	code := withoutComments(text)
	if tooDeep(code) {
		return fault("a file is nested too deeply")
	}

	return namesIn(code, visit)
}

func namesIn(code string, visit func(name string, called bool, arguments []string) error) error {
	for pos := 0; pos < len(code); {
		switch end := nameEnd(code, pos); {
		case code[pos] == '"' || code[pos] == '\'':
			pos = quoteEnd(code, pos)
		case strings.HasPrefix(code[pos:], "**"):
			return fault("arguments are unpacked")
		case end == pos:
			pos++
		default:
			rest := strings.TrimLeft(code[end:], " \t\r\n")
			called := strings.HasPrefix(rest, "(")

			var arguments []string

			var err error

			if called {
				arguments, err = argumentsOf(rest)
			}

			if err == nil {
				err = visit(code[pos:end], called, arguments)
			}

			if err != nil {
				return err
			}

			pos = end
		}
	}

	return nil
}

// The named texts of a call. A value that is no plain text is empty, and so is one with an escape.
func namedTexts(arguments []string) map[string]string {
	out := map[string]string{}

	for _, argument := range arguments {
		set, err := argumentValue(argument)
		if err != nil {
			key, _, named := strings.Cut(argument, "=")
			if named {
				out[strings.TrimSpace(key)] = ""
			}

			continue
		}

		text, isText := set.value.(string)
		if !isText || strings.Contains(text, "\\") {
			text = ""
		}

		out[set.key] = text
	}

	return out
}

func checkLoad(text string) error {
	var bound []string

	err := eachName(text, func(name string, called bool, arguments []string) error {
		if name != "load" || !called || len(arguments) == 0 {
			return nil
		}

		module := strings.Trim(strings.TrimSpace(arguments[0]), `"'`)

		for _, argument := range arguments[1:] {
			local, symbol, renamed := strings.Cut(argument, "=")
			if !renamed {
				symbol = local
			}

			local = strings.Trim(strings.TrimSpace(local), `"'`)
			symbol = strings.Trim(strings.TrimSpace(symbol), `"'`)

			if local == libraryRule {
				bound = append(bound, module+" "+symbol)
			}
		}

		return nil
	})
	if err != nil {
		return err
	}

	if !slices.Equal(bound, []string{checkRules + " " + libraryRule}) {
		return fault("rattle_library is not loaded from %s", checkRules)
	}

	return nil
}

// @rattle has to stay the rules of Rattle: nothing in MODULE.bazel may give the name to something else.
func checkRattleRepo(data []byte) error {
	if data == nil {
		return nil
	}

	depends := false

	err := eachName(string(data), func(name string, called bool, arguments []string) error {
		if !called {
			return checkPassedOn(name)
		}

		texts := namedTexts(arguments)
		depends = depends || name == checkDep && texts[keyName] == checkRepo

		return checkModuleCall(name, texts, arguments)
	})
	if err == nil && !depends {
		return fault("MODULE.bazel has no bazel_dep of rattle")
	}

	return err
}

// A name that stands alone could be called under another name.
func checkPassedOn(name string) error {
	switch {
	case name == checkInclude,
		name == checkDep,
		name == "use_repo_rule",
		strings.HasSuffix(name, "_override"):
		return fault("MODULE.bazel passes %s on", name)
	default:
		return nil
	}
}

func checkModuleCall(name string, texts map[string]string, arguments []string) error {
	if name == checkInclude {
		return fault("MODULE.bazel includes a file")
	}

	override := strings.HasSuffix(name, "_override")
	if override && !othersModule(texts) || !override && takesRattle(name, texts) ||
		name == "use_repo" && mentionsRattle(arguments) {
		return fault("MODULE.bazel changes what @rattle is, in %s", name)
	}

	return nil
}

// An override says which module it changes, and it is another one.
func othersModule(texts map[string]string) bool {
	return texts["module_name"] != "" && texts["module_name"] != checkRepo
}

// Whether a call other than an override gives the name rattle to something else.
func takesRattle(name string, texts map[string]string) bool {
	own := name == checkDep && texts[keyName] == checkRepo
	module, named := texts["module_name"]
	alias, renamed := texts["repo_name"]

	switch {
	case named && module == "", renamed && (alias == "" || (alias == checkRepo) != own):
		return true
	case name == checkDep:
		return texts[keyName] == ""
	default:
		return texts[keyName] == checkRepo
	}
}

func mentionsRattle(arguments []string) bool {
	return slices.ContainsFunc(arguments, func(argument string) bool {
		key, value, named := strings.Cut(argument, "=")
		if !named {
			value = key
		}

		return strings.TrimSpace(key) == checkRepo ||
			strings.Trim(strings.TrimSpace(value), `"'`) == checkRepo
	})
}
