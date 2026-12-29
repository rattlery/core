package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"slices"
	"strings"
)

// starFile is a BUILD or .bzl file as words.
type starFile struct {
	// loads maps each loaded word to the .bzl file of the package it comes from.
	loads map[string]string
	// rules maps the implementation of a rule to the name of the rule.
	rules map[string]string
	// vars are the strings that each top level name can hold, and open those not all seen.
	vars       map[string][]string
	open       map[string]bool
	words      []lexeme
	match      []int
	statements []int
	digest     [sha256.Size]byte
	// libraries tells a .bzl file that can declare a rattle_library.
	libraries bool
}

const (
	wordGenrule = "genrule"
	wordActions = "actions"
	wordNative  = "native"
	wordDef     = "def"
	wordLoad    = "load"
	bzlExt      = ".bzl"
	noStep      = -1
	// valueAt and callAt count from a name, over "=" to the value and over "= rule" to its "(".
	valueAt = 2
	callAt  = 3
)

func isIdent(word lexeme) bool { return !word.quoted && startsWord(word.text) }

func (s *starFile) is(at int, sign string) bool {
	return at >= 0 && at < len(s.words) && isSign(s.words[at], sign)
}

// paired gives where each bracket closes, and whether all do.
func paired(words []lexeme) ([]int, bool) {
	match := make([]int, len(words))

	var open []int

	whole := true

	for pos := range words {
		match[pos] = pos

		switch {
		case words[pos].quoted:
		case opens(words[pos].text):
			open = append(open, pos)
		case closes(words[pos].text) && len(open) > 0:
			match[open[len(open)-1]] = pos
			open = open[:len(open)-1]
		case closes(words[pos].text):
			whole = false
		default:
		}
	}

	for _, pos := range open {
		match[pos] = len(words) - 1
	}

	return match, whole && len(open) == 0
}

func digestOf(words []lexeme) [sha256.Size]byte {
	sum := sha256.New()

	for idx := range words {
		mark := "w"
		if words[idx].quoted {
			mark = "s"
		}

		_, _ = sum.Write([]byte(mark + words[idx].text + "\x00"))
	}

	return [sha256.Size]byte(sum.Sum(nil))
}

// parseStar reads one file, or says why it is not whole.
func (r *codeReader) parseStar(rel string) *starFile {
	r.starBytes += r.files[rel]
	if r.starBytes > maxAllStar {
		r.allLibrary = true
		r.miss(rel, 0, "too much build code to read")

		return nil
	}

	text, ok := r.open(rel, maxBuildFile)
	if !ok {
		r.allLibrary = true

		return nil
	}

	out := r.scanStar(rel, text)

	for pos := range out.words {
		if pos == 0 || out.words[pos].head {
			out.statements = append(out.statements, pos)
		}

		out.libraries = out.libraries ||
			!out.words[pos].quoted && out.words[pos].text == libraryRule
	}

	r.ruleNames(out)

	return out
}

func (r *codeReader) scanStar(rel, text string) *starFile {
	scan := tokens(text)
	if scan.broken > 0 {
		r.allLibrary = true
		r.miss(rel, scan.broken, "a string does not end")
	}

	match, whole := paired(scan.words)
	if !whole {
		r.allLibrary = true
		r.miss(rel, 1, "its brackets do not pair up")
	}

	if line := loneReturn(text); line > 0 {
		r.miss(rel, line, "has a carriage return without a line feed")
	}

	return &starFile{
		words: scan.words, match: match, statements: nil, digest: digestOf(scan.words),
		loads: map[string]string{}, rules: map[string]string{}, vars: map[string][]string{},
		open: map[string]bool{}, libraries: false,
	}
}

// ruleNames notes each rule by its implementation, which is written above it.
func (r *codeReader) ruleNames(file *starFile) {
	for _, from := range file.statements {
		if file.is(from+1, "=") && file.is(from+valueAt, "rule") && file.is(from+callAt, "(") {
			if got, ok := r.arguments(file, from+callAt)["implementation"]; ok &&
				got.from < got.end {
				file.rules[file.words[got.from].text] = file.words[from].text
			}
		}
	}
}

// starlark reads every build file of the package and lists the commands and links they hold.
func (r *codeReader) starlark() {
	builds := r.parseAll()

	// The .bzl files first, so that a BUILD file knows what it calls.
	for _, rel := range r.names {
		if file := r.stars[rel]; file != nil && path.Ext(rel) == bzlExt {
			r.statements(rel, file)
		}
	}

	for _, rel := range builds {
		if file := r.stars[rel]; file != nil {
			r.graph.packages[folderPath(rel)] = true
			r.statements(rel, file)
		}
	}
}

// parseAll reads the .bzl and BUILD files, and gives the BUILD files.
func (r *codeReader) parseAll() []string {
	var builds []string

	names := buildNames()

	for _, rel := range r.names {
		base := path.Base(rel)
		_, preferred := r.files[path.Join(path.Dir(rel), names[0])]
		build := base == names[0] || base == names[1] && !preferred

		if !build && path.Ext(base) != bzlExt || r.outOfTime(rel) {
			continue
		}

		if file := r.parseStar(rel); file != nil {
			r.stars[rel] = file
		}

		if build {
			builds = append(builds, rel)
		}
	}

	return builds
}

func folderPath(rel string) string {
	if dir := path.Dir(rel); dir != "." {
		return dir
	}

	return ""
}

func (r *codeReader) statements(rel string, file *starFile) {
	for idx, from := range file.statements {
		until := len(file.words)
		if idx+1 < len(file.statements) {
			until = file.statements[idx+1]
		}

		if r.outOfTime(rel) {
			return
		}

		r.statement(rel, file, from, until)
	}
}

func (r *codeReader) statement(rel string, file *starFile, from, until int) {
	head := file.words[from]

	switch {
	case isSign(head, wordLoad) && file.is(from+1, "("):
		r.loadOf(rel, file, from+1)

		return
	case isIdent(head) && file.is(from+1, "="):
		r.assignment(file, from, until)
	default:
	}

	step := ""
	if isSign(head, wordDef) && from+1 < until {
		step = file.words[from+1].text
	}

	first := len(r.graph.targets)

	if path.Ext(rel) != bzlExt {
		r.targets(rel, file, from, until)
	}

	for pos := from; pos < until; pos++ {
		r.word(rel, file, pos, step, first)
	}
}

// targets notes each call of a statement of a BUILD file.
func (r *codeReader) targets(rel string, file *starFile, from, until int) {
	digest := digestOf(file.words[from:until])

	for pos := from; pos < until; pos++ {
		if isIdent(file.words[pos]) && file.is(pos+1, "(") {
			r.target(rel, file, pos, digest)
			pos = file.match[pos+1]
		}
	}
}

// loadOf notes where each word of a load comes from.
func (r *codeReader) loadOf(rel string, file *starFile, open int) {
	end := file.match[open]
	if open+1 >= end || !file.words[open+1].quoted {
		r.allLibrary = true
		r.miss(rel, file.words[open].line, "has a load that cannot be read")

		return
	}

	module := file.words[open+1].text
	from, local := localFile(r.base(folderPath(rel)), folderPath(rel), module)

	switch {
	case !local && !knownModule(module):
		r.miss(rel, file.words[open].line, "loads "+shown(module)+", which is not in this package")
	case local && r.stars[from] == nil:
		r.allLibrary = true
		r.miss(rel, file.words[open].line, "loads "+shown(module)+", which was not read")
	case local:
		r.noteLoads(file, from, open+valueAt, end)
	default:
	}
}

// noteLoads notes the words that a load of the file from brings in.
func (r *codeReader) noteLoads(file *starFile, from string, start, end int) {
	for pos := start; pos < end; pos++ {
		word := file.words[pos]
		if !word.quoted || file.is(pos+1, "=") {
			continue
		}

		name := word.text
		if file.is(pos-1, "=") {
			name = file.words[pos-valueAt].text
		}

		file.loads[name] = from
		file.libraries = file.libraries || r.stars[from] != nil && r.stars[from].libraries
	}
}

// ownLabel writes a label that names the main repository as "//".
func ownLabel(label string) string {
	for _, own := range mainRepository() {
		if rest, ok := strings.CutPrefix(label, own); ok {
			return "//" + rest
		}
	}

	return label
}

// labelPath is the file that the part of a label after "//" names, below the folder base.
func labelPath(base, rest string) string {
	return path.Join(base, strings.TrimPrefix(strings.ReplaceAll(rest, ":", "/"), "/"))
}

// localFile gives the file of the package that a load names.
func localFile(base, folder, module string) (string, bool) {
	module = ownLabel(module)
	if strings.HasPrefix(module, "@") {
		return "", false
	}

	rest, absolute := strings.CutPrefix(module, "//")
	if !absolute {
		return path.Join(folder, strings.TrimPrefix(module, ":")), true
	}

	return labelPath(base, rest), true
}

// base is the folder that labels with // start at: the nearest module above, else the package.
func (r *codeReader) base(folder string) string {
	for ; folder != "" && folder != "."; folder = path.Dir(folder) {
		if _, there := r.files[path.Join(folder, moduleBazel)]; there {
			return folder
		}
	}

	return ""
}

// knownModule tells rules of Rattle and of Bazel's own ecosystem, which are not the package's.
func knownModule(module string) bool {
	repo, _, _ := strings.Cut(strings.TrimLeft(module, "@"), "//")

	return slices.Contains([]string{
		rattleModule, "rules_cc", "rules_shell", "rules_python", "rules_rust", "rules_license",
		"bazel_skylib", "platforms", "bazel_tools",
	}, repo)
}

func (r *codeReader) assignment(file *starFile, from, until int) {
	name := file.words[from].text

	got, open := r.strings(file, span{from: from + valueAt, end: until})
	file.vars[name], file.open[name] = got, open
}

// maxStrings and maxWork bound what a hostile file can make the reader copy.
const (
	maxStrings = 2000
	maxWork    = 1 << 22
)

func (r *codeReader) spend(cost int) bool {
	r.work += cost
	if r.work <= maxWork {
		return true
	}

	if !r.allLibrary {
		r.miss(".", 0, "the build files are too tangled to follow")
	}

	r.allLibrary = true

	return false
}

// strings gives the texts that a value can hold, and whether it may hold more than those.
func (r *codeReader) strings(file *starFile, value span) ([]string, bool) {
	var out []string

	open := false

	if !r.spend(value.end - value.from) {
		return nil, true
	}

	for pos := value.from; pos < value.end; pos++ {
		known, unsure := r.wordStrings(file, pos)
		out, open = append(out, known...), open || unsure

		if len(out) > maxStrings {
			return out[:maxStrings], true
		}
	}

	return out, open
}

// wordStrings gives what the word at pos adds to a value.
func (r *codeReader) wordStrings(file *starFile, pos int) ([]string, bool) {
	word := file.words[pos]

	switch {
	case word.quoted:
		return []string{word.text}, false
	case isSign(word, "+") || isSign(word, "%") || isSign(word, "."):
		return nil, true
	case !isIdent(word) || file.is(pos+1, "="):
		return nil, false
	case file.is(pos+1, "("):
		return nil, !valueCall(word.text)
	default:
		return r.variable(file, word.text)
	}
}

// variable gives what a name that stands in a value can hold.
func (r *codeReader) variable(file *starFile, name string) ([]string, bool) {
	if name == pyTrue || name == pyFalse || name == pyNone ||
		strings.Trim(name, "0123456789") == "" {
		return nil, false
	}

	known, ok := file.vars[name]
	if !r.spend(len(known)) {
		return nil, true
	}

	return known, !ok || file.open[name]
}

func valueCall(name string) bool {
	return name == globbed || name == selectCall || name == labelCall
}

// arguments gives the values of the keyword arguments of the call whose "(" stands at open.
func (r *codeReader) arguments(file *starFile, open int) map[string]span {
	out := map[string]span{}
	end := file.match[open]
	from := open + 1

	for pos := open + 1; pos <= end && r.spend(1); pos++ {
		switch {
		case pos < end && !file.words[pos].quoted && opens(file.words[pos].text):
			pos = file.match[pos]
		case pos == end || file.is(pos, ","):
			file.keyword(span{from: from, end: pos}, out)

			from = pos + 1
		default:
		}
	}

	return out
}

// keyword notes the argument when it names its value.
func (s *starFile) keyword(arg span, out map[string]span) {
	if arg.from+1 < arg.end && isIdent(s.words[arg.from]) && s.is(arg.from+1, "=") {
		out[s.words[arg.from].text] = span{from: arg.from + valueAt, end: arg.end}
	}
}

// word looks at one word for what runs a command, or hides whether one runs.
func (r *codeReader) word(rel string, file *starFile, pos int, step string, first int) {
	word := file.words[pos]

	switch {
	case isSign(word, "("):
		r.links(rel, file, pos, first)
	case !isIdent(word) || file.is(pos+1, "="):
	case runsCommand(file, pos):
		r.command(rel, file, pos, step, first)
	case (word.text == wordActions || word.text == wordNative) && !file.is(pos+1, "."):
		r.miss(rel, word.line, "hands "+word.text+" on, so what it runs cannot be told")
	default:
	}
}

func runsCommand(file *starFile, pos int) bool {
	switch file.words[pos].text {
	case wordGenrule, "run_shell":
		return true
	case "run":
		return file.is(pos-1, ".") && file.is(pos-valueAt, wordActions)
	case "run_binary", "cargo_build_script":
		return file.is(pos+1, "(")
	default:
		return false
	}
}

func tagsOf(texts []string) []string {
	var out []string

	for _, text := range texts {
		if text == "no-sandbox" || text == "local" || text == "requires-network" {
			out = append(out, text)
		}
	}

	return out
}

// tags gives the tags that the step with these arguments sets.
func (r *codeReader) tags(file *starFile, args map[string]span) []string {
	var tags []string

	for _, key := range []string{attrTags, "execution_requirements"} {
		if got, ok := args[key]; ok {
			texts, _ := r.strings(file, got)
			tags = append(tags, tagsOf(texts)...)
		}
	}

	if got, ok := args["local"]; ok && file.is(got.from, pyTrue) {
		tags = append(tags, "local")
	}

	return tags
}

func (r *codeReader) command(rel string, file *starFile, pos int, step string, first int) {
	args := map[string]span{}
	if file.is(pos+1, "(") {
		args = r.arguments(file, pos+1)
	}

	one := plainFound(rel, file.words[pos].line, "")
	one.hit.Tags = r.tags(file, args)

	if path.Ext(rel) == bzlExt {
		one.bzl = rel
		name, kind := step, "macro "

		if rule, ok := file.rules[step]; ok {
			name, kind = rule, "its own rule "
		}

		one.hit.Step = printable(name, maxShown)
		one.hit.What = kind + shown(name) + " runs a command"
		r.commands = append(r.commands, one)

		return
	}

	name := ""
	if got, ok := args[attrName]; ok && file.words[got.from].quoted {
		name = file.words[got.from].text
	}

	one.target = r.targetAt(first, pos)
	one.hit.Step = printable(name, maxShown)
	one.hit.What = file.words[pos].text + " " + shown(name)

	if got, ok := args["cmd"]; ok {
		texts, _ := r.strings(file, got)
		one.hit.What += " runs " + shown(strings.Join(texts, " "))
	}

	r.commands = append(r.commands, one)
	r.written(rel, file, args)
}

// targetAt gives the target, of those from first on, that the word at pos belongs to.
func (r *codeReader) targetAt(first, pos int) int {
	if first >= len(r.graph.targets) {
		return noStep
	}

	out := first

	for idx := first; idx < len(r.graph.targets); idx++ {
		if target := &r.graph.targets[idx]; target.from <= pos && pos <= target.to {
			out = idx
		}
	}

	return out
}

// written says which sources a step writes, which nobody can read before it runs.
func (r *codeReader) written(rel string, file *starFile, args map[string]span) {
	for _, key := range outputKeys() {
		got, ok := args[key]
		if !ok {
			continue
		}

		texts, _ := r.strings(file, got)

		for _, out := range texts {
			if ext := path.Ext(out); ext == extRt || ext == extRust || otherLanguage(out) != "" {
				r.miss(rel, file.words[got.from].line, "writes "+shown(out)+" while building")
			}
		}
	}
}

// links lists the libraries and linker flags that the call whose "(" stands at open names.
func (r *codeReader) links(rel string, file *starFile, open, first int) {
	args := r.arguments(file, open)

	for _, key := range []string{attrForeign, attrRustForeign} {
		got, ok := args[key]
		if !ok {
			continue
		}

		texts, unknown := r.strings(file, got)
		// A macro hands on what its caller gives, which the BUILD file of the caller shows.
		if len(texts) > 0 || unknown && path.Ext(rel) != bzlExt {
			r.linked(rel, file, got, first, key+" links code that is not Rattle")
		}
	}

	r.flags(rel, file, args, first)
}

// flags lists the libraries that linker flags among the arguments name.
func (r *codeReader) flags(rel string, file *starFile, args map[string]span, first int) {
	for _, key := range []string{"linkopts", "link_flags", "linker_flags", "user_link_flags", "rustc_flags"} {
		got, ok := args[key]
		if !ok {
			continue
		}

		texts, _ := r.strings(file, got)

		for _, text := range texts {
			if name, found := strings.CutPrefix(text, "-l"); found && name != "" {
				r.linked(
					rel,
					file,
					got,
					first,
					"links the library "+shown(strings.TrimPrefix(name, "dylib=")),
				)
			}
		}
	}
}

func (r *codeReader) linked(rel string, file *starFile, value span, first int, what string) {
	one := plainFound(rel, file.words[value.from].line, what)

	if path.Ext(rel) == bzlExt {
		one.bzl = rel
	} else {
		one.target = r.targetAt(first, value.from)
	}

	r.foreign = append(r.foreign, one)
}

func hashOf(parts ...[sha256.Size]byte) string {
	sum := sha256.New()
	for _, part := range parts {
		_, _ = sum.Write(part[:])
	}

	return hex.EncodeToString(sum.Sum(nil))
}
