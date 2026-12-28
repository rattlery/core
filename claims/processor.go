package claims

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	attrProcessor  = "processor"
	plainProcessor = "x86-64-v3"
	wideProcessor  = "x86-64-v4+vbmi2+vnni+vpopcntdq"
	otherwise      = "//conditions:default"
	matcherRule    = "config_setting"
	matcherSetting = "define_values"
	moduleMarker   = "MODULE.bazel"
)

var bzlLabel = regexp.MustCompile(
	`^//([A-Za-z0-9_+-][A-Za-z0-9_.+-]*(/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*)*)?` +
		`:[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.bzl$`,
)

// processors tells whether the build without flags of a processor attribute is one of the plain
// ones, under which a proof holds on every x86-64-v3 machine.
type processors struct {
	matchers map[string]bool
	loaded   map[label]bool
	root     string
}

func newProcessors(root string) *processors {
	return &processors{root: root, matchers: nil, loaded: map[label]bool{}}
}

func (p *processors) taken(got value) bool {
	if got.kind == kindString {
		return plainly(got.str)
	}

	if got.kind == kindSelect {
		return p.selected(got.list)
	}

	return got.kind == kindNamed && p.named(label{pkg: got.list[0], name: got.str})
}

func none() value { return value{str: "", list: nil, kind: kindOther, respelt: false} }

func plainly(processor string) bool { return processor == "" || processor == plainProcessor }

// selected takes a select whose default is plain and whose other keys no build without flags meets.
func (p *processors) selected(entries []string) bool {
	fallback := false

	for _, entry := range entries {
		key, processor, _ := strings.Cut(entry, "\x00")

		switch {
		case key == otherwise:
			if !plainly(processor) {
				return false
			}

			fallback = true
		case !plainly(processor) && processor != wideProcessor, !p.defined(key):
			return false
		default:
		}
	}

	return fallback
}

// defined tells a config_setting of the root that only a --define can meet.
func (p *processors) defined(key string) bool {
	name, ok := strings.CutPrefix(key, "//:")
	if !ok {
		return false
	}

	if p.matchers == nil {
		p.matchers = rootMatchers(p.root)
	}

	return p.matchers[name]
}

func rootMatchers(root string) map[string]bool {
	found, err := rawBuild(root)
	if err != nil || !moduleRoot(root) {
		return map[string]bool{}
	}

	build := parseBuild(root, found.text)

	_, shadowed := build.loads[matcherRule]
	if build.why != "" || shadowed || build.matchers == nil {
		return map[string]bool{}
	}

	return build.matchers
}

func onlyDefines(args map[string]value) bool {
	for key := range args {
		if !slices.Contains([]string{attrName, matcherSetting, attrSeen}, key) {
			return false
		}
	}

	set := args[matcherSetting]

	return set.kind == kindDict && len(set.list) > 0
}

// named follows a loaded name into a .bzl file of this module that only assigns it.
func (p *processors) named(want label) bool {
	taken, known := p.loaded[want]
	if !known {
		got, ok := p.assigned(want)
		taken = ok && p.taken(got)
		p.loaded[want] = taken
	}

	return taken
}

// folder gives the folder of the package pkg of this module.
func (p *processors) folder(pkg string) (string, bool) {
	dir := p.root
	if !moduleRoot(dir) {
		return "", false
	}

	if pkg == "" {
		return dir, true
	}

	for part := range strings.SplitSeq(pkg, "/") {
		dir = filepath.Join(dir, part)

		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || leavesModule(dir) {
			return "", false
		}
	}

	return dir, true
}

// assigned reads the file that want.pkg, a label such as //pkg:file.bzl, stands for.
func (p *processors) assigned(want label) (value, bool) {
	pkg, file, _ := strings.Cut(strings.TrimPrefix(want.pkg, "//"), ":")

	dir, ok := p.folder(pkg)
	if !ok || !slices.ContainsFunc(buildNames(), func(name string) bool {
		return regular(filepath.Join(dir, name))
	}) || !regular(filepath.Join(dir, file)) {
		return none(), false
	}

	raw, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // inside an unpacked package
	if err != nil {
		return none(), false
	}

	return assignment(string(raw), want.name)
}

// moduleRoot also takes the author's file under the name an unpacked package keeps it.
func moduleRoot(dir string) bool {
	return regular(filepath.Join(dir, moduleMarker)) || regular(filepath.Join(dir, AuthorFile))
}

func leavesModule(dir string) bool {
	return slices.ContainsFunc(
		[]string{moduleMarker, "REPO.bazel", "WORKSPACE", "WORKSPACE.bazel"},
		func(marker string) bool {
			_, err := os.Lstat(filepath.Join(dir, marker))

			return err == nil
		},
	)
}

func regular(file string) bool {
	info, err := os.Lstat(file)

	return err == nil && info.Mode().IsRegular()
}

// assignment reads a file that holds a docstring and one assignment of name, and nothing else.
func assignment(text, name string) (value, bool) {
	scan := tokens(text)
	if loneReturn(text) > 0 || scan.broken > 0 {
		return none(), false
	}

	words, ok := assignedTo(scan.words, name)

	switch {
	case !ok:
		return none(), false
	case len(words) == 1 && plainString(words[0]):
		return value{str: words[0].text, list: nil, kind: kindString, respelt: false}, true
	default:
		got, size, read := selector(words)

		return got, read && size == len(words)
	}
}

// assignedTo gives the words after "name =", past a docstring.
func assignedTo(words []lexeme, name string) ([]lexeme, bool) {
	const before = 2

	if len(words) > 1 && words[0].quoted && words[1].head {
		words = words[1:]
	}

	if len(words) <= before || !words[0].head || words[0].quoted || words[0].text != name ||
		!isSign(words[1], "=") {
		return nil, false
	}

	return words[before:], true
}

func isSign(word lexeme, sign string) bool { return !word.quoted && word.text == sign }

func plainString(word lexeme) bool { return word.quoted && !word.opaque }

// selecting walks the words of a select.
type selecting struct {
	words []lexeme
	at    int
}

func (r *selecting) sign(want string) bool {
	if r.at >= len(r.words) || !isSign(r.words[r.at], want) {
		return false
	}

	r.at++

	return true
}

// entry reads one "key": "value" of strings, as the two with a NUL between them.
func (r *selecting) entry() (string, bool) {
	const size = 3

	if r.at+size > len(r.words) {
		return "", false
	}

	key, sign, item := r.words[r.at], r.words[r.at+1], r.words[r.at+2]
	r.at += size

	return key.text + "\x00" + item.text,
		plainString(key) && isSign(sign, ":") && plainString(item)
}

// selector reads select() of one literal dictionary of strings, and gives how many words it takes.
func selector(words []lexeme) (value, int, bool) {
	read := &selecting{words: words, at: 0}
	if !read.sign(selectCall) || !read.sign("(") || !read.sign("{") {
		return none(), 0, false
	}

	entries, ok := read.entries()
	if !ok {
		return none(), 0, false
	}

	read.sign(",")

	return value{str: "", list: entries, kind: kindSelect, respelt: false}, read.at, read.sign(")")
}

func (r *selecting) entries() ([]string, bool) {
	var out []string

	keys := map[string]bool{}

	for !r.sign("}") {
		entry, ok := r.entry()
		key, _, _ := strings.Cut(entry, "\x00")

		if !ok || keys[key] {
			return nil, false
		}

		keys[key] = true

		out = append(out, entry)

		if !r.sign(",") {
			return out, r.sign("}")
		}
	}

	return out, true
}

// processorValue reads a processor attribute that the plain reader cannot: a select, or a loaded
// name. Whether it is taken is told later, where the module is known.
func (e *expression) processorValue() (value, bool) {
	rest := e.words[min(e.at, len(e.words)):]

	ends := func(size int) bool {
		return size < len(rest) && (isSign(rest[size], ",") || isSign(rest[size], ")"))
	}

	if got, size, ok := selector(rest); ok && ends(size) {
		e.at += size

		return got, true
	}

	word := e.peek()
	if module, ok := e.follow[word]; ok && ends(1) {
		e.followed[&e.words[e.at]] = true
		e.at++

		return value{str: word, list: []string{module}, kind: kindNamed, respelt: false}, true
	}

	return none(), false
}

// followsLoad keeps the module of a name that one plain load of this module binds.
func (p *parsed) followsLoad(module lexeme, alias, symbol string) {
	p.bound[alias]++

	if p.bound[alias] == 1 && !module.opaque && bzlLabel.MatchString(module.text) &&
		alias == symbol && !reserved(alias) {
		p.follow[alias] = module.text
	} else {
		delete(p.follow, alias)
	}
}

// onlyAsProcessor doubts a file that uses a followed name for anything else, or binds it again.
func (p *parsed) onlyAsProcessor(words []lexeme) {
	if len(p.followed) == 0 {
		return
	}

	lines := map[string]int{}
	other := map[string]bool{}

	for word := range p.followed {
		lines[word.text] = 0
	}

	for index := range words {
		word := &words[index]
		if _, used := lines[word.text]; used && !word.quoted {
			lines[word.text] = word.line
			other[word.text] = other[word.text] || !p.followed[word]
		}
	}

	for _, name := range slices.Sorted(maps.Keys(lines)) {
		if p.bound[name] != 1 || other[name] {
			p.doubtf(
				lines[name], "it uses %s for more than processor",
				quoted(name, quotedWord),
			)
		}
	}
}
