package claims

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// spares are what takes a function out of the crate's mark, and replaces does so for both marks.
	spares   = regexp.MustCompile(`\b(?:partial|total_if|panics_only_if)\b|` + specClause)
	replaces = regexp.MustCompile(`\bpanics_only_if\b|` + specClause)
	writes   = regexp.MustCompile(`\bmod\b`)
	requires = regexp.MustCompile(`\b(?:requires\s*\*?\s*\w*|ghost\s+\w+\s*:)\s*\{`)
	changed  = regexp.MustCompile(
		`(?s)\bcfg_attr\b.*(?:\b(?:partial|total_if|panics_only_if)\b|` + specClause + `)`,
	)
	derives  = regexp.MustCompile(`\bderive\s*\(([^()]*)\)`)
	derived  = regexp.MustCompile(`(?:(\w+)\s*::\s*)?(?:\w+\s*::\s*)*(\w+)\s*(?:,|$)`)
	called   = regexp.MustCompile(`(?:(\w+)\s*::\s*)?(?:\w+\s*::\s*)*(\w+)\s*!\s*[(\[{]`)
	imported = regexp.MustCompile(`\buse\s+(?:::\s*)?(\w*)([^;]*);`)
	macroUse = regexp.MustCompile(`\bmacro_use\b[^\]]*\]\s*(?:pub\s+)?extern\s+crate\b`)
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
		addCalls(into, called, r.out[r.pathStart():r.pos+1], r.pos)
	}

	end := rustEnd(r.text, r.pos, allBrackets, r.hide)
	if end < 0 {
		r.stop(noEnd)

		return
	}

	group := r.out[r.pos:end]
	r.writes(group)

	addCalls(into, called, group, r.pos)

	if items {
		r.derive(group, r.pos)
	}

	r.hide(r.pos+1, end-1)
	r.push(tokenGroup, "", r.pos)
	r.pos = end

	if text == "{" {
		r.ended()
	}
}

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

// pathStart gives where the path of a called macro starts, as far back as the last tokens go.
func (r *reader) pathStart() int {
	back := second
	for back+second <= len(r.last) && r.back(back+1).is("::") {
		back += second
	}

	return r.back(back).at
}

// addCalls keeps the macros that a text calls. One that a path from another crate leads to has no name.
func addCalls(into *[]rustToken, form *regexp.Regexp, text []byte, start int) {
	for _, found := range form.FindAllSubmatch(text, -1) {
		name := string(found[2])
		if strings.Contains(rustKeywords, " "+name+" ") {
			continue
		}

		if from := string(found[1]); from != "" && !strings.Contains(ownRoots, " "+from+" ") {
			name = ""
		}

		*into = append(*into, rustToken{kind: tokenWord, text: name, at: start})
	}
}

// foreignNames gives what a file brings in from other crates. A path may also start at a module
// that is declared beside it.
func foreignNames(text string) []string {
	var names []string

	if macroUse.MatchString(text) {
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
}

// namesOfMacros gives the macros that the crate defines and the names that it brings from others.
func namesOfMacros(sources map[string]*source) macroNames {
	defined, foreign := map[string]bool{}, map[string]bool{}

	for _, one := range sources {
		for _, name := range one.defines {
			defined[name] = true
		}

		for _, name := range slices.Concat(one.imports, foreignNames(one.text)) {
			foreign[name] = true
		}
	}

	return macroNames{defined: defined, foreign: foreign}
}

// callsUnread tells whether a macro that writes items is not among those of the crate.
func callsUnread(sources map[string]*source) bool {
	names := namesOfMacros(sources)
	defined, foreign := names.defined, names.foreign
	unknown := func(name string) bool {
		return !defined[name] && !strings.Contains(plainMacros, " "+name+" ")
	}
	atTop := func(name string) bool { return foreign[name] || unknown(name) }
	// A body may call what is not listed, so there only a foreign origin counts.
	inBody := func(name string) bool {
		return name == "" || name == "include" || foreign[name] ||
			foreign[allNames] && unknown(name)
	}

	for _, one := range sources {
		if slices.ContainsFunc(one.calls, atTop) || slices.ContainsFunc(one.inner, inBody) {
			return true
		}
	}

	return false
}
