package claims

import (
	"bytes"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// spares are what takes a function out of the crate's mark, and replaces does so for both marks.
	spares       = regexp.MustCompile(`\b(?:partial|total_if|panics_only_if)\b|` + specClause)
	replaces     = regexp.MustCompile(`\bpanics_only_if\b|` + specClause)
	writes       = regexp.MustCompile(`\bmod\b`)
	functionWord = regexp.MustCompile(`\bfn\b`)
	requires     = regexp.MustCompile(`\b(?:requires\s*\*?\s*\w*|ghost\s+\w+\s*:)\s*\{`)
	changed      = regexp.MustCompile(
		`(?s)\bcfg_attr\b.*(?:\b(?:partial|total_if|panics_only_if)\b|` + specClause + `)`,
	)
	renamed = regexp.MustCompile(`(?:r#)?(\w+)\s+as\s+(?:r#)?(\w+)`)
	derives = regexp.MustCompile(`\bderive\s*\(([^()]*)\)`)
	derived = regexp.MustCompile(
		`(?:(?:r#)?(\w+)\s*::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?(\w+)\s*(?:,|$)`,
	)
	called = regexp.MustCompile(
		`(?:(?:r#)?(\w+)\s*::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?(\w+)\s*!\s*[(\[{]`,
	)
	imported = regexp.MustCompile(`\buse\s+(?:::\s*)?(\w*)([^;]*);`)
	// bounding finds a bound in what a macro may write, and generics a type parameter after a name.
	bounding = regexp.MustCompile(
		`\b(?:fn|impl|trait)\b[^(){};]*<[^(){};]*\w\s*:[^:]|\bwhere\b|:[\s&]*(?:mut\s+)?impl\b`,
	)
	generics = regexp.MustCompile(`^\s*<(?:[^<>]*,)?\s*[A-Za-z_]\w*\s*[,:=>]`)
	later    = regexp.MustCompile(`\basync\b[^(){};]*\bfn\b`)
	anyWord  = regexp.MustCompile(`\w+`)
)

const (
	specClause = `\bspec\s*\w*\s*\{`

	ownRoots = " crate self super std core alloc "
	// allNames stands for the names that a glob or macro_use brings in, which are not spelt.
	allNames = "*"
	// plainMacros write no function that a mark of the crate could leave out.
	plainMacros = " macro_rules thread_local compile_error assert assert_eq assert_ne debug_assert " +
		"debug_assert_eq debug_assert_ne panic todo unimplemented unreachable format format_args " +
		"print println eprint eprintln write writeln vec matches concat stringify line file column " +
		"module_path env option_env include_str include_bytes cfg dbg addr_of addr_of_mut pin prove " +
		"Clone Copy Debug Default Drop Eq Hash Ord PartialEq PartialOrd "
	// beyondPrelude are those of them that no prelude names, so a glob may bring another.
	beyondPrelude = " addr_of addr_of_mut include_bytes pin "
	// assembles and passesBang are what a text does that together may make a call no one wrote.
	wordInclude = "include"
	wordMod     = "mod"
	extRust     = ".rs"
	extRt       = ".rt"
	lemmasDir   = "lemmas"
	srcDir      = "src"
	assembles   = "assembles"
	passesBang  = "bang"
	// cratePaths are the roots that lead to what the crate declares, or imports from anywhere.
	cratePaths = " crate self super "
)

// macro is a text that may take functions out of the crate's mark.
type macro struct {
	at     int
	spares bool
	panics bool
	// bound says that it may write functions that require something.
	bound bool
	// unread says that it may bring code that is not read.
	unread bool
	// generic says that it may write functions with type bounds.
	generic bool
	async   bool
}

// attribute reads what is in the brackets as code, since it may hold a clause or a proof.
func (r *reader) attribute() {
	if r.marking.level == 0 {
		start := r.back(1)
		if start.is("!") {
			start = r.back(second)
		}

		r.marking = marking{at: start.at, level: len(r.frames)}
	}

	r.enter(newFrame("", r.top().owner), "[")
}

// marked ends the outermost attribute.
func (r *reader) marked() {
	start := r.marking.at
	r.marking = marking{at: 0, level: 0}
	text := r.out[start : r.pos+1]
	found := attribute.FindSubmatch(text)

	switch top := r.top(); {
	case found == nil:
		r.unusual(text, start)
	case len(found[1]) == 0:
		if !slices.Contains(top.marks, string(found[2])) {
			top.marks = append(top.marks, string(found[2]))
		}
	case len(r.frames) == 1:
		r.crate = append(r.crate, rustToken{kind: tokenGroup, text: string(found[2]), at: start})
	default:
	}

	if open := bytes.IndexByte(text, '{'); open >= 0 {
		r.hide(start+open, start+1+max(open, bytes.LastIndexByte(text, '}')))
	}

	r.push(tokenGroup, "", start)
}

func (r *reader) unusual(text []byte, start int) {
	if changed.Match(text) {
		r.macros = append(
			r.macros,
			macro{
				at: start, spares: false, panics: false, bound: false, unread: true,
				generic: false, async: false,
			},
		)
	}

	if derives.Match(text) && !slices.Contains(r.top().marks, markDerive) {
		r.top().marks = append(r.top().marks, markDerive)
	}

	r.derive(text, start)
}

// derivesFor keeps that a type with parameters derives, whose functions take their methods as given.
func (r *reader) derivesFor(name rustToken) {
	if slices.Contains(r.top().marks, markDerive) &&
		generics.MatchString(r.text[name.at+len(name.text):]) {
		r.macros = append(r.macros, macro{
			at: name.at, spares: false, panics: false, bound: false, unread: false,
			generic: true, async: false,
		})
	}
}

func (r *reader) derive(text []byte, at int) {
	for _, list := range derives.FindAllSubmatch(text, -1) {
		addCalls(&r.calls, derived, list[1], at)
	}
}

func (r *reader) macro(text string) {
	defines := r.back(1).ident()
	items := defines || r.top().within != "" && r.top().sig == nil

	if defines {
		r.defines = append(r.defines, r.back(1))
	}

	into := &r.calls
	if !items {
		into = &r.inner
	}

	if !defines {
		addCalls(into, called, r.out[r.path:r.pos+1], r.pos)
	}

	end := rustEnd(r.text, r.pos, allBrackets, r.hide)
	if end < 0 {
		r.stop(noEnd)

		return
	}

	group := r.out[r.pos:end]
	r.writes(group)
	r.wraps = r.wraps || functionWord.Match(group)

	addCalls(into, called, group, r.pos)

	if items {
		r.derive(group, r.pos)
	}

	r.splits(string(group))

	r.hide(r.pos+1, end-1)
	r.push(tokenGroup, "", r.pos)
	r.pos = end

	if text == "{" {
		r.ended()
	}
}

// splits keeps what the rules of a macro of the crate, or the arguments of a call, may do to hide
// whose macro is called.
func (r *reader) splits(group string) {
	var found splitting
	if r.back(1).ident() {
		found = splitsCall(group)
		found.written = found.written || foreignMacroUse(group)
	} else {
		found = splitting{
			written: false, assembled: false,
			bang: passesABang(group, r.back(second).text),
		}
	}

	if found.written {
		r.calls = append(r.calls, rustToken{kind: tokenWord, text: "", at: r.pos})
	}

	if found.assembled {
		r.split = append(r.split, rustToken{kind: tokenWord, text: assembles, at: r.pos})
	}

	if found.bang {
		r.split = append(r.split, rustToken{kind: tokenWord, text: passesBang, at: r.pos})
	}
}

func isPlain(name string) bool { return strings.Contains(plainMacros, " "+name+" ") }

func (r *reader) writes(group []byte) {
	found := macro{
		at: r.pos, spares: spares.Match(group), panics: replaces.Match(group),
		bound: requires.Match(group), unread: writes.Match(group),
		generic: bounding.Match(group), async: later.Match(group),
	}
	if found.spares || found.bound || found.unread || found.generic || found.async {
		r.macros = append(r.macros, found)
	}
}

// addCalls keeps the macros that a text calls. One that a path from another crate leads to has no
// name, and one behind a path of the crate keeps the steps of that path before its name.
func addCalls(into *[]rustToken, form *regexp.Regexp, text []byte, start int) {
	for _, loc := range form.FindAllSubmatchIndex(text, -1) {
		name := string(text[loc[4]:loc[5]])
		raw := bytes.HasSuffix(text[:loc[4]], []byte("r#"))

		if !raw && strings.Contains(rustKeywords, " "+name+" ") {
			continue
		}

		if loc[2] >= 0 {
			name = behind(string(text[loc[0]:loc[5]]))
		}

		*into = append(*into, rustToken{kind: tokenWord, text: name, at: start})
	}
}

// behind gives the name of a macro that a path leads to, with the steps that the crate must own.
func behind(path string) string {
	steps := strings.Split(path, "::")
	for idx, step := range steps {
		steps[idx] = strings.TrimPrefix(strings.TrimSpace(step), "r#")
	}

	if !strings.Contains(ownRoots, " "+steps[0]+" ") {
		return ""
	}

	if !strings.Contains(cratePaths, " "+steps[0]+" ") {
		return steps[len(steps)-1]
	}

	steps = slices.DeleteFunc(steps, func(step string) bool {
		return strings.Contains(cratePaths, " "+step+" ")
	})

	return strings.Join(steps, "::")
}

// foreignNames gives what a file brings in from other crates. A path may also start at a module
// that is declared beside it.
func foreignNames(text string) []string {
	var names []string

	if foreignMacroUse(text) {
		names = append(names, allNames)
	}

	uses := imported.FindAllStringSubmatchIndex(text, -1)
	if len(uses) == 0 {
		return names
	}

	modules := modDecl.FindAllStringSubmatchIndex(text, -1)
	around := blocks(text, append(slices.Clone(uses), modules...))
	beside := map[string]bool{}

	for _, loc := range modules {
		beside[strconv.Itoa(around[loc[0]])+" "+text[loc[2]:loc[3]]] = true
	}

	for _, loc := range uses {
		root := text[loc[2]:loc[3]]
		if !strings.Contains(ownRoots, " "+root+" ") &&
			!beside[strconv.Itoa(around[loc[0]])+" "+root] {
			names = append(names, anyWord.FindAllString(text[loc[4]:loc[5]], -1)...)
			if strings.Contains(text[loc[4]:loc[5]], allNames) {
				names = append(names, allNames)
			}
		}
	}

	return names
}

// rename is one name that a use gives another.
type rename struct{ from, name string }

func renamesIn(text string) []rename {
	var out []rename

	for _, use := range imported.FindAllString(text, -1) {
		for _, found := range renamed.FindAllStringSubmatch(use, -1) {
			out = append(out, rename{from: found[1], name: found[2]})
		}
	}

	return out
}

// follow adds to the foreign names every name under which a use hides include, a foreign name, or a
// macro that may write anything behind a name that writes nothing, and every further name of those.
func follow(foreign map[string]bool, renames []rename) {
	further := map[string][]string{}
	todo := slices.AppendSeq([]string{wordInclude}, maps.Keys(foreign))

	for _, one := range renames {
		further[one.from] = append(further[one.from], one.name)

		if isPlain(one.name) && !isPlain(one.from) && strings.ToLower(one.name) == one.name {
			foreign[one.name] = true
			todo = append(todo, one.name)
		}
	}

	for len(todo) > 0 {
		from := todo[len(todo)-1]
		todo = todo[:len(todo)-1]

		for _, name := range further[from] {
			if !foreign[name] {
				foreign[name] = true
				todo = append(todo, name)
			}
		}
	}
}

// blocks gives for the start of each match where the braces around it open.
func blocks(text string, matches [][]int) map[int]int {
	around := make(map[int]int, len(matches))
	for _, loc := range matches {
		around[loc[0]] = 0
	}

	open := []int{0}

	for pos := range len(text) {
		if _, found := around[pos]; found {
			around[pos] = open[len(open)-1]
		}

		switch depth := nesting(text[pos]); {
		case depth > 0:
			open = append(open, pos)
		case depth < 0 && len(open) > 1:
			open = open[:len(open)-1]
		default:
		}
	}

	return around
}

type macroNames struct {
	defined map[string]bool
	foreign map[string]bool
	modules map[string]bool
}

// namesOfMacros gives the macros and modules that the crate declares and the names that it brings
// from others.
func namesOfMacros(sources map[string]*source) macroNames {
	found := macroNames{
		defined: map[string]bool{}, foreign: map[string]bool{}, modules: map[string]bool{},
	}

	var renames []rename

	for _, one := range sources {
		renames = append(renames, one.renames...)

		for _, name := range one.defines {
			found.defined[name] = true
		}

		for _, name := range slices.Concat(one.imports, foreignNames(one.text)) {
			found.foreign[name] = true
		}

		for _, decl := range modDecl.FindAllStringSubmatch(one.text, -1) {
			found.modules[decl[1]] = true
		}
	}

	follow(found.foreign, renames)

	return found
}

// owner is the one rule on whose macro a name is. It gives the name alone, or nothing where the
// path to it may lead to another crate.
func (n macroNames) owner(call string) string {
	steps := strings.Split(call, "::")
	for _, step := range steps[:len(steps)-1] {
		if !n.modules[step] || n.foreign[step] {
			return ""
		}
	}

	return steps[len(steps)-1]
}

// hidden tells whether a glob from another crate may give the name.
func (n macroNames) hidden(name string) bool {
	return n.foreign[allNames] && !n.defined[name] &&
		(!isPlain(name) || strings.Contains(beyondPrelude, " "+name+" "))
}

// atTop tells whether a call at the top of a file may be of code that is not read.
func (n macroNames) atTop(call string) bool {
	name := n.owner(call)

	return n.foreign[name] || !n.defined[name] && !isPlain(name) || n.hidden(name)
}

// inBody is the same for a call in a body, which may be of what is not listed, so that there only a
// foreign origin counts.
func (n macroNames) inBody(call string) bool {
	name := n.owner(call)

	return name == "" || name == wordInclude || n.foreign[name] || n.hidden(name)
}

// callsUnread tells whether a macro that writes items is not among those of the crate.
func callsUnread(sources map[string]*source) bool {
	names := namesOfMacros(sources)
	split := map[string]bool{}

	for _, one := range sources {
		if slices.ContainsFunc(one.calls, names.atTop) ||
			slices.ContainsFunc(one.inner, names.inBody) {
			return true
		}

		for _, does := range one.split {
			split[does] = true
		}
	}

	return split[assembles] && split[passesBang]
}
