package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

type starFile struct {
	loads      map[string]string
	aliases    map[string]string
	rules      map[string]string
	forwards   map[string]bool
	vars       map[string][]string
	open       map[string]bool
	words      []lexeme
	match      []int
	statements []int
	digest     [sha256.Size]byte
	libraries  bool
}

const (
	wordGenrule = "genrule"
	wordActions = "actions"
	wordNative  = "native"
	wordDef     = "def"
	wordLoad    = "load"
	bzlExt      = ".bzl"
	noStep      = -1
	valueAt     = 2
	callAt      = 3
)

func isIdent(word lexeme) bool { return !word.quoted && startsWord(word.text) }

func (s *starFile) is(at int, sign string) bool {
	return at >= 0 && at < len(s.words) && isSign(s.words[at], sign)
}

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

func (r *codeReader) parseStar(rel string) *starFile {
	r.starBytes += r.files[rel]
	if r.starBytes > maxAllStar {
		r.ranOut(rel, "too much build code to read, so this and more was not read")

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
	r.noteForwards(out)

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
		words:      scan.words,
		match:      match,
		statements: nil,
		digest:     digestOf(scan.words),
		loads:      map[string]string{},
		aliases:    map[string]string{},
		rules:      map[string]string{},
		forwards:   map[string]bool{},
		vars:       map[string][]string{},
		open:       map[string]bool{},
		libraries:  false,
	}
}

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

func (r *codeReader) starlark() {
	builds := r.parseAll()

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

	r.words(rel, file, from, until, step, first)
}

func (r *codeReader) words(rel string, file *starFile, from, until int, step string, first int) {
	for pos := from; pos < until; pos++ {
		if pos%timeCheck == 0 && r.outOfTime(rel) {
			return
		}

		r.word(rel, file, pos, step, first)
	}
}

func (r *codeReader) targets(rel string, file *starFile, from, until int) {
	digest := digestOf(file.words[from:until])

	for pos := from; pos < until; pos++ {
		if isIdent(file.words[pos]) && file.is(pos+1, "(") {
			if r.outOfTime(rel) {
				return
			}

			r.target(rel, file, pos, digest)
			pos = file.match[pos+1]
		}
	}
}

func (r *codeReader) loadOf(rel string, file *starFile, open int) {
	end := file.match[open]
	if open+1 >= end || !file.words[open+1].quoted {
		r.allLibrary = true
		r.miss(rel, file.words[open].line, "has a load that cannot be read")

		return
	}

	noteAliases(file, open+valueAt, end)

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

func noteAliases(file *starFile, start, end int) {
	for pos := start; pos < end; pos++ {
		if file.words[pos].quoted && file.is(pos-1, "=") {
			file.aliases[file.words[pos-valueAt].text] = file.words[pos].text
		}
	}
}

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

func ownLabel(label string) string {
	for _, own := range mainRepository() {
		if rest, ok := strings.CutPrefix(label, own); ok {
			return "//" + rest
		}
	}

	return label
}

func labelPath(base, rest string) string {
	return path.Join(base, strings.TrimPrefix(strings.ReplaceAll(rest, ":", "/"), "/"))
}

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

func (r *codeReader) base(folder string) string {
	for ; folder != "" && folder != "."; folder = path.Dir(folder) {
		if _, there := r.files[path.Join(folder, moduleBazel)]; there {
			return folder
		}
	}

	return ""
}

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

const (
	maxStrings   = 2000
	maxWork      = 1 << 22
	maxText      = 1 << 27
	attrLinkOpts = "linkopts"
	wordCost     = 16
	shortPattern = 64
	timeCheck    = 1 << 10
)

func (r *codeReader) spend(cost int) bool {
	r.work += cost
	if r.work > maxWork {
		return r.tangled()
	}

	return !r.outOfTime(".")
}

func (r *codeReader) spendText(size int) bool {
	r.textBytes += size
	if r.textBytes > maxText {
		return r.tangled()
	}

	return !r.outOfTime(".")
}

func (r *codeReader) tangled() bool {
	r.ranOut(".", "the build files are too tangled to follow, so not all of them was read")

	return false
}

func (r *codeReader) strings(file *starFile, value span) ([]string, bool) {
	var out []string

	open := false

	if !r.spend(value.end - value.from) {
		return nil, true
	}

	for pos := value.from; pos < value.end; pos++ {
		known, unsure := r.wordStrings(file, pos)

		size := 0
		for _, text := range known {
			size += len(text)
		}

		if !r.spendText(size) {
			return out, true
		}

		out, open = append(out, known...), open || unsure

		if len(out) > maxStrings {
			return out[:maxStrings], true
		}
	}

	return out, open
}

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

func (s *starFile) keyword(arg span, out map[string]span) {
	if arg.from+1 < arg.end && isIdent(s.words[arg.from]) && s.is(arg.from+1, "=") {
		out[s.words[arg.from].text] = span{from: arg.from + valueAt, end: arg.end}
	}
}

func (r *codeReader) word(rel string, file *starFile, pos int, step string, first int) {
	word := file.words[pos]
	if hidden := hiddenBy(rel, file, pos); hidden != "" {
		r.miss(rel, word.line, hidden)

		return
	}

	switch {
	case isSign(word, "("):
		r.links(rel, file, pos, first)
	case !isIdent(word) || file.is(pos+1, "="):
	case runsCommand(file, pos):
		r.command(rel, file, pos, step, first)
	case handedOn(file, pos):
		r.miss(rel, word.line, "hands "+word.text+" on, so what it runs cannot be told")
	default:
	}
}

func hiddenBy(rel string, file *starFile, pos int) string {
	word := file.words[pos]

	switch {
	case word.quoted && (linkKey(file, pos) || linkSet(file, pos)):
		return "puts " + word.text + " in a dictionary, so what is linked cannot be told"
	case isSign(word, "**") && path.Ext(rel) != bzlExt && (file.is(pos-1, "(") || file.is(pos-1, ",")):
		return "takes arguments from a dictionary, so what they hold cannot be told"
	case looksUp(file, pos):
		return "looks a name up, so what it runs cannot be told"
	default:
		return ""
	}
}

func linkKey(file *starFile, pos int) bool {
	switch file.words[pos].text {
	case attrForeign, attrRustForeign, attrLinkOpts:
		return file.is(pos+1, ":") && !file.is(pos+valueAt, "attr")
	default:
		return false
	}
}

func linkSet(file *starFile, pos int) bool {
	switch file.words[pos].text {
	case attrForeign, attrRustForeign, attrLinkOpts:
		return file.is(pos-1, "[") && file.is(pos+1, "]") ||
			file.is(pos-1, "(") && file.is(pos-valueAt, "setdefault")
	default:
		return false
	}
}

func looksUp(file *starFile, pos int) bool {
	if word := file.words[pos]; !isIdent(word) || word.text != "getattr" || !file.is(pos+1, "(") {
		return false
	}

	if file.is(pos+valueAt, "ctx") && file.is(pos+valueAt+1, ",") {
		return true
	}

	end := file.match[pos+1]
	for at := pos + valueAt; at < min(end, pos+lookAhead); at++ {
		if word := file.words[at]; word.quoted && slices.Contains(commandNames(), word.text) {
			return true
		}
	}

	return false
}

const lookAhead = 12

func commandNames() []string { return []string{wordActions, "run", "run_shell", wordGenrule} }

func runsCommand(file *starFile, pos int) bool {
	switch name := file.calledBy(file.words[pos].text); name {
	case wordGenrule, "run_shell":
		return true
	case "run":
		return file.is(pos-1, ".") && file.is(pos-valueAt, wordActions)
	default:
		return runner(name) && file.is(pos+1, "(")
	}
}

func handedOn(file *starFile, pos int) bool {
	switch name := file.words[pos].text; name {
	case wordActions, wordNative:
		return !file.is(pos+1, ".")
	default:
		return runner(file.calledBy(name)) && !file.is(pos+1, "(")
	}
}

func (s *starFile) calledBy(name string) string {
	if original, ok := s.aliases[name]; ok {
		return original
	}

	return name
}

func runner(name string) bool { return name == "run_binary" || name == "cargo_build_script" }

func tagsOf(texts []string) []string {
	var out []string

	for _, text := range texts {
		if text == "no-sandbox" || text == "local" || text == "requires-network" {
			out = append(out, text)
		}
	}

	return out
}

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
		r.keep(&r.commands, &one)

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
		one.hit.What += " runs " + shown(joined(texts))
	}

	r.keep(&r.commands, &one)
	r.written(rel, file, args)
}

func joined(texts []string) string {
	const limit = maxShown*utf8.UTFMax + 1

	parts, size := []string{}, 0

	for _, text := range texts {
		if size >= limit {
			break
		}

		parts = append(parts, text[:min(len(text), limit)])
		size += len(text) + 1
	}

	return strings.Join(parts, " ")
}

func (r *codeReader) targetAt(first, pos int) int {
	if first >= len(r.graph.targets) {
		return noStep
	}

	after, _ := slices.BinarySearchFunc(
		r.graph.targets[first:],
		pos,
		func(target buildTarget, at int) int {
			r.probes++

			if target.from <= at {
				return -1
			}

			return 1
		},
	)

	return first + max(after-1, 0)
}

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

func (r *codeReader) links(rel string, file *starFile, open, first int) {
	args := r.arguments(file, open)

	for _, key := range []string{attrForeign, attrRustForeign} {
		got, ok := args[key]
		if !ok {
			continue
		}

		texts, unknown := r.strings(file, got)
		if len(texts) > 0 || unknown && path.Ext(rel) != bzlExt {
			r.linked(rel, file, got, first, key+" links code that is not Rattle")
		}
	}

	r.flags(rel, file, args, first)
}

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

	r.keep(&r.foreign, &one)
}

func hashOf(parts ...[sha256.Size]byte) string {
	sum := sha256.New()
	for _, part := range parts {
		_, _ = sum.Write(part[:])
	}

	return hex.EncodeToString(sum.Sum(nil))
}
