package claims

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	aliasRule     = "alias"
	loadStatement = "load"
)

// renamedRule stands for the module of rattle_library when a load gives that another name.
const renamedRule = "rattle_library under another name"

// use is a use of a loaded word, or a call that nothing explains, with its name when it has one.
type use struct {
	module string
	name   string
	line   int
}

func (p *parsed) use(word, name string, line int) {
	module, ok := p.loads[word]
	if ok || name != "" {
		p.uses = append(p.uses, use{module: module, name: name, line: line})
	}
}

// alias is a target that gives another one a name.
type alias struct {
	name   string
	actual string
	line   int
}

// external tells a module of a repository other than rattle, bazel_tools and the workspace.
func external(module string) bool {
	return strings.HasPrefix(module, "@") &&
		!slices.ContainsFunc(
			[]string{rattlePrefix, "@bazel_tools//", "@//", "@@//"},
			func(prefix string) bool { return strings.HasPrefix(module, prefix) },
		)
}

// offered tells a load, under its own name, of a public rule of the other modules that the
// checker's MODULE.bazel names.
func offered(module lexeme, alias, rule string) bool {
	if module.opaque || alias != rule {
		return false
	}

	for folder, rules := range map[string][]string{
		"@rules_cc//cc:":         {"cc_binary", "cc_import", "cc_library", "cc_test"},
		"@rules_python//python:": {"py_binary", "py_library", "py_test"},
		"@rules_shell//shell:":   {"sh_binary", "sh_library", "sh_test"},
	} {
		file, ok := strings.CutPrefix(module.text, folder)
		if ok && slices.Contains(rules, rule) &&
			(file == rule+".bzl" || file == "defs.bzl" && !strings.HasPrefix(rule, "sh_")) {
			return true
		}
	}

	return false
}

// declaresNothing tells the words before a "(" that can declare no library.
func declaresNothing(word string) bool {
	return slices.Contains([]string{
		"and",
		"or",
		"not",
		"in",
		"if",
		"else",
		"for",
		loadStatement,
		globbed,
		selectCall,
		labelCall,
		packageRule,
		testRule,
		binaryRule,
		"len",
		"str",
		"int",
		"bool",
		"list",
		"dict",
		"tuple",
		"set",
		"range",
		"sorted",
		"reversed",
		"enumerate",
		"zip",
		"max",
		"min",
		"any",
		"all",
		"repr",
		"type",
		"hasattr",
		"print",
		"fail",
		"depset",
		"package_name",
		"repository_name",
		"package_relative_label",
		"module_name",
		"module_version",
		"existing_rule",
	}, word)
}

func (p *parsed) hide(line int) {
	if p.hidden == 0 {
		p.hidden = line
	}
}

// spelt is the name that a call gives, when it can be read.
type spelt struct {
	name string
	read bool
}

// sight keeps the names that a statement may give a library or an alias, and marks the file when
// one cannot be read. Variables stand for their values only in a plain call, since a loop or a
// comprehension may give the same word another value.
func (p *parsed) sight(words []lexeme) {
	if !words[0].quoted && words[0].text == loadStatement {
		return
	}

	for index, word := range words {
		if word.quoted || word.text == "" || !wordByte(word.text[0]) {
			continue
		}

		if !follows(words, index) {
			p.mentioned(word)

			continue
		}

		var vars map[string]value
		if index == 0 {
			vars = p.vars
		}

		p.sighted(words, index, vars)
	}
}

// follows tells a word that a "(" follows.
func follows(words []lexeme, index int) bool {
	return index+1 < len(words) && !words[index+1].quoted && words[index+1].text == "("
}

// mentioned takes a word that is not called, which something else may call.
func (p *parsed) mentioned(word lexeme) {
	if word.text == libraryRule || word.text == aliasRule && p.builtin[aliasRule] {
		p.hide(word.line)
	}

	p.use(word.text, "", word.line)
}

// loadedOver tells a word that a load took for something else than the rules of Rattle.
func (p *parsed) loadedOver(word string) bool {
	module, ok := p.loads[word]

	return ok && module != rulesFile
}

func (p *parsed) sighted(words []lexeme, index int, vars map[string]value) {
	word, args := words[index], words[index+2:]
	base, method := receiver(words, index)
	name, read := argument(args, attrName, vars)
	given := spelt{name: name, read: read}

	switch {
	case method && base.quoted, declaresNothing(word.text) && (method || !p.loadedOver(word.text)):
	case word.text == aliasRule && p.builtin[aliasRule]:
		p.aliased(word.line, given, args, vars)
	case !method && p.builtin[word.text]:
	default:
		p.unexplained(word, base.text, method, given)
	}
}

func (p *parsed) aliased(line int, given spelt, args []lexeme, vars map[string]value) {
	if !given.read {
		p.hide(line)
	}

	actual, _ := argument(args, "actual", vars)
	p.aliases = append(p.aliases, alias{name: given.name, actual: actual, line: line})
}

// unexplained takes a call that no rule of Bazel or Rattle explains.
func (p *parsed) unexplained(word lexeme, base string, method bool, given spelt) {
	switch {
	case word.text != libraryRule && method:
		p.use(base, given.name, word.line)
	case word.text != libraryRule || p.loadedOver(libraryRule):
		p.use(word.text, given.name, word.line)
	case given.read:
		p.names = append(p.names, given.name)
	default:
		p.hide(word.line)
	}
}

// receiver gives what a method is called on.
func receiver(words []lexeme, at int) (lexeme, bool) {
	if at < 2 || words[at-1].quoted || words[at-1].text != "." {
		return lexeme{text: "", line: 0, quoted: false, opaque: false, head: false}, false
	}

	return words[at-2], true
}

// argument reads the string that a call gives by name, from the words after its "(".
func argument(words []lexeme, key string, vars map[string]value) (string, bool) {
	depth := 0

	for index := 0; index+2 < len(words) && depth >= 0; index++ {
		word := words[index]

		switch {
		case word.quoted:
		case opens(word.text):
			depth++
		case closes(word.text):
			depth--
		case depth == 0 && word.text == key && words[index+1].text == "=":
			return plainString(words[index+2:], vars)
		default:
		}
	}

	return "", false
}

func plainString(words []lexeme, vars map[string]value) (string, bool) {
	expr := &expression{
		vars:       vars,
		words:      words,
		at:         0,
		positional: 0,
		failed:     false,
		opaque:     false,
	}
	got := expr.read(0)
	ended := expr.peek() == "," || expr.peek() == ")"

	return got.str, ended && !expr.failed && !expr.opaque && got.kind == kindString
}

// standsIn tells an output that has the name of a file in the archive.
func (p *parsed) standsIn(out string) bool {
	if p.dir == "" || !filepath.IsLocal(out) {
		return false
	}

	info, err := os.Stat(filepath.Join(p.dir, filepath.FromSlash(out)))

	return err == nil && info.Mode().IsRegular()
}
