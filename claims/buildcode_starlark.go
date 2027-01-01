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
	lists      map[string]bool
	aliases    map[string]string
	rules      map[string]string
	forwards   map[string]bool
	vars       map[string][]string
	open       map[string]bool
	loads      map[string]string
	loops      map[string]bool
	none       map[string]bool
	partial    map[string]bool
	words      []lexeme
	statements []int
	match      []int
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

	// A build that sets these can fill OUT_DIR without a build script.
	r.scripted = r.scripted || slices.ContainsFunc(scan.words, func(word lexeme) bool {
		return word.text == "rustc_env" || word.text == "rustc_env_files"
	})

	return &starFile{
		words:      scan.words,
		match:      match,
		statements: nil,
		digest:     digestOf(scan.words),
		loads:      map[string]string{},
		aliases:    map[string]string{},
		rules:      map[string]string{},
		forwards:   map[string]bool{},
		lists:      map[string]bool{},
		loops:      map[string]bool{},
		none:       map[string]bool{},
		partial:    map[string]bool{},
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

	if isSign(head, wordLoad) && file.is(from+1, "(") {
		r.loadOf(rel, file, from+1)

		return
	}

	r.defines(file, from, until)

	step := ""
	if isSign(head, wordDef) && from+1 < until {
		step = file.words[from+1].text
	}

	first := len(r.graph.targets)

	restore := r.bindLoops(file, from, until)
	defer restore()

	if path.Ext(rel) != bzlExt {
		r.targets(rel, file, from, until)
	}

	r.words(rel, file, from, until, step, first)
}

func (r *codeReader) defines(file *starFile, from, until int) {
	head := file.words[from]
	if isIdent(head) && file.is(from+1, "=") {
		r.assignment(file, from, until)

		return
	}

	file.unplain(from, until)
}

// A name that gets its value in any other way is not plainly written.
func (s *starFile) unplain(from, until int) {
	for pos := from; pos < until && isIdent(s.words[pos]) && !s.is(pos+1, "("); pos += 2 {
		s.partial[s.words[pos].text] = true

		if !s.is(pos+1, ",") {
			break
		}
	}

	if isSign(s.words[from], wordDef) && s.is(from+valueAt, "(") {
		s.parameters(from+valueAt, min(until, s.match[from+valueAt]))
	}

	for pos := from + valueAt; pos < until; pos++ {
		if s.is(pos, "=") && s.is(pos-valueAt, ":") {
			s.partial[s.words[pos-1].text] = true
		}
	}
}

func (s *starFile) parameters(open, end int) {
	for pos := open + 1; pos < end; pos++ {
		if isIdent(s.words[pos]) &&
			(s.is(pos-1, "(") || s.is(pos-1, ",") || s.is(pos-1, "*") || s.is(pos-1, "**")) {
			s.partial[s.words[pos].text] = true
		}
	}
}

func (s *starFile) bound(name string) bool {
	_, set := s.vars[name]
	_, loaded := s.loads[name]

	return set || loaded || s.partial[name]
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
	case !local && knownModule(module):
	case !local || !r.has(from):
		r.miss(rel, file.words[open].line, "loads "+shown(module)+", which is not in this package")
	case r.stars[from] == nil:
		r.allLibrary = true
		r.miss(rel, file.words[open].line, "loads "+shown(module)+", which was not read")
	default:
		r.noteLoads(file, from, open+valueAt, end)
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

	bound := file.bound(name)
	got, open := r.strings(file, span{from: from + valueAt, end: until})
	file.vars[name], file.open[name] = got, open
	file.none[name] = file.none[name] || file.mayBeNone(span{from: from + valueAt, end: until})
	file.lists[name] = from+valueAt < until && file.startsList(from+valueAt)
	file.partial[name] = bound || from+valueAt < until &&
		r.partly(file, span{from: from + valueAt, end: until})
}

func (s *starFile) startsList(pos int) bool {
	word := s.words[pos]

	return isSign(word, "[") || isSign(word, globbed) && s.is(pos+1, "(") ||
		isIdent(word) && s.lists[word.text]
}

// A + between lists adds no name that is not written, unlike one between strings.
func (s *starFile) joinsLists(pos int) bool {
	if pos == 0 || pos+1 >= len(s.words) || s.words[pos-1].quoted || s.words[pos+1].quoted {
		return false
	}

	left := s.words[pos-1]

	return isSign(left, "]") || isSign(left, ")") || isIdent(left) && s.lists[left.text] ||
		s.startsList(pos+1)
}

// A loop name is plainly written only when it is new and its whole list is written out.
func (r *codeReader) bindLoops(file *starFile, from, until int) func() {
	var undo []func()

	for pos := from; pos < until; pos++ {
		if isSign(file.words[pos], "for") {
			undo = append(undo, r.bindLoop(file, pos, pos == from, until)...)
		}
	}

	return func() {
		for _, restore := range slices.Backward(undo) {
			restore()
		}
	}
}

func (r *codeReader) bindLoop(file *starFile, pos int, statement bool, until int) []func() {
	end := pos + 1

	names := file.loopNames(&end, until)
	if len(names) == 0 {
		return nil
	}

	var undo []func()

	list := end == pos+valueAt && file.is(end+1, "[")
	plain := list && !file.bound(names[0]) && r.wholeList(file, end+1, until)

	for _, name := range names {
		undo = append(undo, file.shadow(name, statement))
		file.partial[name] = file.partial[name] || !plain
	}

	if list {
		got, open := r.strings(file, span{from: end + valueAt, end: file.match[end+1]})
		file.vars[names[0]], file.open[names[0]], file.loops[names[0]] = got, open, true
	}

	return undo
}

// The names between for and in, leaving end where the in stands.
func (s *starFile) loopNames(end *int, until int) []string {
	var names []string

	for ; *end < until && !s.is(*end, "in") && !s.is(*end, "for"); *end++ {
		if isIdent(s.words[*end]) {
			names = append(names, s.words[*end].text)
		}
	}

	if !s.is(*end, "in") {
		return nil
	}

	return names
}

// Whether the list that opens here is all there is to loop over, each part written.
func (r *codeReader) wholeList(file *starFile, open, until int) bool {
	end := file.match[open]
	after := end + 1
	whole := after >= until || file.is(after, "]") || file.is(after, ")") || file.is(after, "}") ||
		file.is(after, "for") || file.is(after, "if")

	return end > open && whole && !r.partly(file, span{from: open + 1, end: end})
}

// Takes a name out of sight for a loop. The loop of a statement leaves it not plainly written.
func (s *starFile) shadow(name string, statement bool) func() {
	got, set := s.vars[name]
	open, loop, partial := s.open[name], s.loops[name], s.partial[name]

	delete(s.vars, name)
	delete(s.open, name)
	delete(s.loops, name)

	return func() {
		delete(s.vars, name)
		delete(s.open, name)
		delete(s.loops, name)

		if set {
			s.vars[name], s.open[name], s.loops[name] = got, open, loop
		}

		s.partial[name] = partial || statement && s.partial[name]
	}
}

const (
	maxStrings   = 2000
	maxWork      = 1 << 22
	maxText      = 1 << 27
	attrLinkOpts = "linkopts"
	loopAt       = 3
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
	r.ranOut(".", "the build files are too tangled to follow, so we did not read all of them")

	return false
}

func (r *codeReader) strings(file *starFile, value span) ([]string, bool) {
	var out []string

	open := false

	if !r.spend(value.end - value.from) {
		return nil, true
	}

	skip := span{from: -1, end: -1}

	for pos := value.from; pos < value.end; pos++ {
		if pos == skip.from {
			pos = skip.end - 1

			continue
		}

		if other, ok := r.otherwise(file, pos, value.end); ok {
			pos = other

			continue
		}

		skip = r.excluded(file, pos, skip)
		known, unsure := r.suffixed(file, &pos, value.end)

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

// The condition of "a if c else b" puts nothing in a list. It is passed over only where both values are
// written, so that no value stands for all there is when the other may be anything.
func (r *codeReader) otherwise(file *starFile, pos, end int) (int, bool) {
	if !file.is(pos, "if") {
		return 0, false
	}

	for next := pos + 1; next < end; next++ {
		if !r.spend(1) {
			return end, true
		}

		word := file.words[next]
		if isOpening(word) {
			next = max(next, file.match[next])

			continue
		}

		if endsCondition(word) {
			return next, isSign(word, "else") && file.writtenValue(pos-1, "]") &&
				file.writtenValue(next+1, "[")
		}
	}

	return 0, false
}

func (s *starFile) writtenValue(at int, bracket string) bool {
	return at >= 0 && at < len(s.words) && (s.words[at].quoted || s.words[at].text == bracket)
}

// Bazel takes an attribute's default for None, wherever in the value it comes from.
func (s *starFile) mayBeNone(value span) bool {
	for pos := value.from; pos < value.end; pos++ {
		if word := s.words[pos]; !word.quoted && (word.text == pyNone || s.none[word.text]) {
			return true
		}
	}

	return false
}

func (s *starFile) takesDefaultSources(args map[string]span) bool {
	got, set := args[attrSources]

	return !set || s.mayBeNone(got)
}

// No condition holds a bare "if" or "for", so one scan never passes the next one's start.
func endsCondition(word lexeme) bool {
	return isSign(word, "else") || isSign(word, "if") || isSign(word, "for") ||
		isSign(word, ",") || closes(word.text) && !word.quoted
}

func isOpening(word lexeme) bool {
	return isSign(word, "(") || isSign(word, "[") || isSign(word, "{")
}

// What a glob leaves out names nothing that is built.
func (r *codeReader) excluded(file *starFile, pos int, last span) span {
	if isSign(file.words[pos], globbed) && file.is(pos+1, "(") {
		if got, ok := r.arguments(file, pos+1)["exclude"]; ok && got.from < got.end {
			return got
		}
	}

	return last
}

// A name a comprehension binds, with a written ending: each full name is known.
func (r *codeReader) suffixed(file *starFile, pos *int, end int) ([]string, bool) {
	start := *pos
	word := file.words[start]

	if !isIdent(word) || !file.loops[word.text] || start+valueAt >= end ||
		!file.is(start+1, "+") || !file.words[start+valueAt].quoted {
		return r.wordStrings(file, start)
	}

	*pos = start + valueAt
	ending := file.words[*pos].text
	names, unsure := r.variable(file, word.text)
	out := make([]string, 0, len(names))

	for _, name := range names {
		if !r.spendText(len(name) + len(ending)) {
			return out, true
		}

		out = append(out, name+ending)
	}

	return out, unsure
}

func (r *codeReader) wordStrings(file *starFile, pos int) ([]string, bool) {
	word := file.words[pos]

	switch {
	case word.quoted:
		return []string{word.text}, false
	case isSign(word, "+"):
		return nil, !file.joinsLists(pos)
	case isSign(word, "%") || isSign(word, "."):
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
	if constant(name) {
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
	if arg.from+valueAt < arg.end && isIdent(s.words[arg.from]) && s.is(arg.from+1, "=") {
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
		r.miss(
			rel,
			word.line,
			"passes the build step to other code, so we cannot tell what it runs",
		)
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
		name, kind := step, "build helper "

		if rule, ok := file.rules[step]; ok {
			name, kind = rule, "custom build rule "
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
	one.hit.What = "build step"

	if name != "" {
		one.hit.What += " " + shown(name)
	}

	r.script(file, args, &one)
	r.keep(&r.commands, &one)
	r.written(&one, file, args)
}

// The command Bazel runs on Linux: cmd_bash where it is set, else cmd.
func (r *codeReader) script(file *starFile, args map[string]span, step *found) {
	got, ok := args["cmd_bash"]
	if !ok || got.end-got.from == 1 && file.is(got.from, pyNone) {
		got, ok = args["cmd"]
	}

	if !ok {
		return
	}

	if r.partly(file, got) {
		one := plainFound(step.hit.File, file.words[got.from].line,
			step.hit.What+" has a command made partly by code, so we cannot read all of it")
		one.source, one.target = "", step.target
		r.keep(&r.unread, &one)
	}

	texts, _ := r.strings(file, got)
	if command := cleaned(joined(texts)); command != "" {
		step.hit.What += " runs: " + command
	}
}

// Whether a part of a text is made by code, so what is written is not all of it.
func (r *codeReader) partly(file *starFile, value span) bool {
	if !r.spend(value.end - value.from) {
		return true
	}

	for pos := value.from; pos < value.end; pos++ {
		if file.madeAt(pos) {
			return true
		}
	}

	return false
}

// Anything but written strings, plain names and what joins them counts as made by code.
func (s *starFile) madeAt(pos int) bool {
	switch word := s.words[pos]; {
	case word.quoted || constant(word.text):
		return false
	case !isIdent(word):
		return !s.joins(pos)
	case s.is(pos+1, "="):
		return false
	case s.is(pos+1, "("):
		return !valueCall(word.text)
	default:
		_, known := s.vars[word.text]

		return !known || s.partial[word.text]
	}
}

// Whether a sign only puts written parts together. A bracket after a value picks a part of it.
func (s *starFile) joins(pos int) bool {
	switch s.words[pos].text {
	case "+", ")", "]", "{", "}", ",", ":", "=", `\`:
		return true
	case "(", "[":
		if pos == 0 {
			return true
		}

		before := s.words[pos-1]

		return isIdent(before) && valueCall(before.text) ||
			!before.quoted && !isIdent(before) && !closes(before.text)
	default:
		return false
	}
}

func constant(name string) bool {
	return name == pyTrue || name == pyFalse || name == pyNone ||
		strings.Trim(name, "0123456789") == ""
}

func joined(texts []string) string {
	const limit = maxShown*utf8.UTFMax + 1

	var out []byte

	for _, text := range texts {
		for word := range strings.FieldsSeq(text) {
			if len(out) >= limit {
				return string(out)
			}

			if len(out) > 0 {
				out = append(out, ' ')
			}

			out = append(out, word[:min(len(word), limit)]...)
		}
	}

	return string(out)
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

func (r *codeReader) written(step *found, file *starFile, args map[string]span) {
	for _, key := range outputKeys() {
		got, ok := args[key]
		if !ok {
			continue
		}

		texts, _ := r.strings(file, got)

		for _, out := range texts {
			if ext := path.Ext(out); ext == extRt || ext == extRust || otherLanguage(out) != "" {
				one := plainFound(
					step.hit.File,
					file.words[got.from].line,
					"writes "+shown(out)+" while building",
				)
				one.source, one.target = "", step.target
				r.keep(&r.unread, &one)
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
		if len(texts) >= maxStrings {
			r.miss(rel, file.words[got.from].line, "names too many flags to read them all")
		}

		for _, what := range libraryRows(texts) {
			r.linked(rel, file, got, first, what)
		}
	}
}

// The libraries the flags ask for, each once.
func linkedNames(texts []string) []string {
	var names []string

	seen := map[string]bool{}

	for _, text := range texts {
		name, found := strings.CutPrefix(text, "-l")
		if name = strings.TrimPrefix(name, "dylib="); found && name != "" && !seen[name] {
			seen[name] = true
			names = append(names, shown(name))
		}
	}

	return names
}

// As many rows as it takes to name every library.
func libraryRows(texts []string) []string {
	var rows []string

	for names := linkedNames(texts); len(names) > 0; {
		count, size := 1, len(names[0])
		for count < len(names) && size+len(names[count]) <= maxFilePath {
			size += len(names[count])
			count++
		}

		what := "links the library "
		if count > 1 {
			what = "links the libraries "
		}

		rows = append(rows, what+strings.Join(names[:count], ", "))
		names = names[count:]
	}

	return rows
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
