package claims

import (
	"cmp"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const BuildRules = 3

const (
	InLibrary = "library"
	Elsewhere = "elsewhere"
)

const (
	MaxHits = 200

	maxShown     = 80
	maxFilePath  = 200
	maxEntries   = 20000
	maxFolders   = 32
	maxBuildFile = 1 << 20
	maxAllStar   = 8 << 20
	maxSource    = 4 << 20
	maxAllSource = 64 << 20
	readingTime  = time.Minute
	headBytes    = 8
)

type Hit struct {
	File  string   `json:"file"`
	What  string   `json:"what"`
	Where string   `json:"where"`
	Step  string   `json:"step,omitempty"`
	Hash  string   `json:"hash,omitempty"`
	Tags  []string `json:"tags,omitempty"`
	Line  int      `json:"line"`
}

//nolint:tagliatelle // the hub's contract is snake_case
type Code struct {
	Commands     []Hit `json:"commands"`
	Foreign      []Hit `json:"foreign"`
	Unread       []Hit `json:"unread"`
	Rules        int   `json:"rules"`
	MoreCommands int   `json:"more_commands,omitempty"`
	MoreForeign  int   `json:"more_foreign,omitempty"`
	MoreUnread   int   `json:"more_unread,omitempty"`
	Partial      bool  `json:"partial,omitempty"`
}

type codeReader struct {
	deadline   time.Time
	needs      map[string]bool
	matched    map[string][]string
	files      map[string]int64
	stars      map[string]*starFile
	digests    map[string][32]byte
	users      map[string][]string
	root       string
	graph      buildGraph
	names      []string
	gaveUp     []found
	commands   kept
	unread     kept
	foreign    kept
	starBytes  int64
	readBytes  int64
	work       int
	textBytes  int
	probes     int
	hashed     int64
	resolved   bool
	scripted   bool
	late       bool
	allLibrary bool
}

type found struct {
	source string
	bzl    string
	hit    Hit
	target int
}

func BuildCode(root string) Code { return newCodeReader(root).run() }

func newCodeReader(root string) *codeReader {
	return &codeReader{
		deadline:   time.Now().Add(readingTime),
		files:      map[string]int64{},
		stars:      map[string]*starFile{},
		digests:    map[string][32]byte{},
		graph:      newGraph(),
		commands:   kept{all: nil, sources: [2]int{}, more: 0},
		foreign:    kept{all: nil, sources: [2]int{}, more: 0},
		unread:     kept{all: nil, sources: [2]int{}, more: 0},
		gaveUp:     nil,
		users:      nil,
		needs:      map[string]bool{},
		matched:    map[string][]string{},
		root:       root,
		names:      nil,
		starBytes:  0,
		readBytes:  0,
		work:       0,
		textBytes:  0,
		probes:     0,
		hashed:     0,
		resolved:   false,
		scripted:   false,
		late:       false,
		allLibrary: false,
	}
}

func (r *codeReader) run() Code {
	r.walk()
	r.starlark()
	r.resolve()
	r.resolved = true
	r.scripted = r.scripted || r.namesBuildScript()
	r.sources()

	return r.result()
}

func (r *codeReader) miss(file string, line int, what string) {
	one := plainFound(file, line, what)
	if ext := path.Ext(file); ext != extRt && ext != extRust {
		one.source = ""
	}

	r.keep(&r.unread, &one)
}

func plainFound(file string, line int, what string) found {
	return found{
		source: file, bzl: "", target: -1,
		hit: Hit{File: file, Line: line, What: what, Where: "", Step: "", Tags: nil, Hash: ""},
	}
}

func (r *codeReader) outOfTime(file string) bool {
	if !r.late && time.Now().After(r.deadline) {
		r.late = true
		r.ranOut(file, "reading took too long, so this and what follows was not read")
	}

	return r.late
}

func (r *codeReader) walk() {
	entries := 0

	err := filepath.WalkDir(r.root, func(full string, entry fs.DirEntry, err error) error {
		rel, relErr := filepath.Rel(r.root, full)
		if relErr != nil {
			rel = full
		}

		rel = filepath.ToSlash(rel)
		entries++

		switch {
		case entries > maxEntries || r.outOfTime(rel):
			r.ranOut(rel, "too many files, so this and what follows was not read")

			return fs.SkipAll
		default:
			return r.visit(rel, entry, err)
		}
	})
	if err != nil {
		r.miss(".", 0, "the package cannot be listed")
	}

	slices.Sort(r.names)
}

func (r *codeReader) visit(rel string, entry fs.DirEntry, walkErr error) error {
	switch {
	case walkErr != nil:
		r.miss(rel, 0, "cannot be opened")
	case entry.IsDir():
		if strings.Count(rel, "/") >= maxFolders {
			r.miss(rel, 0, "a folder this deep is not read")

			return fs.SkipDir
		}
	case !entry.Type().IsRegular():
		r.miss(rel, 0, "a link or special file, which is not followed")
	default:
		info, err := entry.Info()
		if err != nil {
			r.miss(rel, 0, "cannot be opened")

			return nil //nolint:nilerr // said above, and the rest is still read
		}

		r.files[rel] = info.Size()
		r.names = append(r.names, rel)
	}

	return nil
}

func (r *codeReader) open(rel string, limit int64) (string, bool) {
	if r.files[rel] > limit {
		r.miss(rel, 0, "too large to read")

		return "", false
	}

	raw, err := os.ReadFile(filepath.Join(r.root, filepath.FromSlash(rel)))
	if err != nil {
		r.miss(rel, 0, "cannot be opened")

		return "", false
	}

	if !utf8.Valid(raw) {
		r.miss(rel, 0, "is not UTF-8 text")
	}

	return string(raw), true
}

func (r *codeReader) head(rel string) []byte {
	file, err := os.Open(filepath.Join(r.root, filepath.FromSlash(rel)))
	if err != nil {
		r.miss(rel, 0, "cannot be opened")

		return nil
	}

	out := make([]byte, headBytes)
	size, err := io.ReadFull(file, out)
	closeErr := file.Close()

	if err != nil && size == 0 && r.files[rel] > 0 || closeErr != nil {
		r.miss(rel, 0, "cannot be opened")
	}

	return out[:size]
}

const machO = "a compiled macOS file"

func compiled(head []byte) string {
	for _, one := range []struct{ magic, kind string }{
		{"\x7fELF", "a compiled Linux file"},
		{"!<arch>\n", "a compiled library"},
		{"\x00asm", "a compiled WebAssembly file"},
		{"BC\xc0\xde", "compiled LLVM code"},
		{"\xfe\xed\xfa\xce", machO},
		{"\xfe\xed\xfa\xcf", machO},
		{"\xce\xfa\xed\xfe", machO},
		{"\xcf\xfa\xed\xfe", machO},
		{"\xca\xfe\xba\xbe", "a compiled file"},
	} {
		if strings.HasPrefix(string(head), one.magic) {
			return one.kind
		}
	}

	if strings.HasPrefix(string(head), "MZ") && slices.Contains(head, 0) {
		return "a compiled Windows file"
	}

	return ""
}

const cPlusPlus = "C++ source"

func otherLanguage(rel string) string {
	ext := path.Ext(rel)
	if ext == ".C" || ext == ".S" {
		ext = strings.ToLower(ext)
	}

	return map[string]string{
		".c": "C source", ".h": "a C header", ".cc": cPlusPlus, ".cpp": cPlusPlus, ".cxx": cPlusPlus, ".c++": cPlusPlus,
		".hpp": "a C++ header", ".hh": "a C++ header", ".s": "assembly source", ".asm": "assembly source",
		".cu": "CUDA source", ".cuh": "CUDA source", ".m": "Objective-C source", ".mm": "Objective-C++ source",
	}[ext]
}

func (r *codeReader) sources() {
	for _, rel := range r.names {
		if r.outOfTime(rel) {
			return
		}

		if kind := compiled(r.head(rel)); kind != "" {
			r.other(rel, 0, kind)

			continue
		}

		switch ext := path.Ext(rel); {
		case ext == extRt || ext == extRust:
			r.rust(rel)
		case otherLanguage(rel) != "":
			r.other(rel, 0, otherLanguage(rel))
		default:
		}
	}
}

func (r *codeReader) other(rel string, line int, what string) {
	one := plainFound(rel, line, what)
	r.keep(&r.foreign, &one)
}

const buildScript = "build.rs"

func (r *codeReader) namesBuildScript() bool {
	for file := range r.graph.used {
		if path.Base(file) == buildScript {
			return true
		}
	}

	return false
}

func (r *codeReader) rust(rel string) {
	// Cargo's build script, which Bazel runs only when a target names it.
	if path.Base(rel) == buildScript && !r.graph.named(rel) {
		return
	}

	r.readBytes += r.files[rel]
	if r.readBytes > maxAllSource {
		r.ranOut(rel, "too much source to read, so this and more was not read")

		return
	}

	raw, ok := r.open(rel, maxSource)
	if !ok {
		return
	}

	text := withoutPreamble(rel, strings.TrimPrefix(raw, string(rune(byteOrderMark))))
	r.rustText(rel, text)

	if below := belowShebang(text); below != text {
		r.rustText(rel, below)
	}
}

func (r *codeReader) rustText(rel, text string) {
	if !strings.Contains(text, wordExtern) && !strings.Contains(text, "include") &&
		!strings.Contains(text, "path") {
		return
	}

	code := []byte(rustBare(text))
	if strings.Contains(text, "test") {
		blankItems(code, cfgTest, readRust(text).braces)
		blankModules(code, onlyTest)
	}

	if path.Ext(rel) == extRt {
		blankOwnABI(code, text)
	}

	bare := string(code)
	lines := newLineFinder(bare)

	r.externs(rel, bare, lines)
	r.brought(rel, text, bare, lines)
}

func eachMatch(pattern *regexp.Regexp, text string, visit func(start, end int) bool) {
	for next := 0; next < len(text); {
		loc := pattern.FindStringIndex(text[next:])
		if len(loc) == 0 || !visit(next+loc[0], next+loc[1]) {
			return
		}

		next += max(loc[1], 1)
	}
}

// An extern "Rattle" block is Rattle calling Rattle, unless the file says anywhere what to link.
func blankOwnABI(code []byte, text string) {
	if linkWord.Match(code) {
		return
	}

	for _, loc := range externWord.FindAllIndex(code, -1) {
		if ownABI.MatchString(text[loc[0]:]) {
			copy(code[loc[0]:loc[1]], strings.Repeat(" ", loc[1]-loc[0]))
		}
	}
}

var (
	ownABI   = regexp.MustCompile(`^extern\s*"Rattle"`)
	linkWord = regexp.MustCompile(`\blink(?:_name|_ordinal)?\b`)
)

func (r *codeReader) externs(rel, code string, lines *lineFinder) {
	if !strings.Contains(code, wordExtern) {
		return
	}

	found := false

	eachMatch(externWord, code, func(start, _ int) bool {
		if !noImport.MatchString(code[start:]) {
			found = true

			r.other(rel, lines.of(start), externWhat(rel))
		}

		return !r.outOfTime(rel)
	})

	if !found && declaresForeign(code) {
		r.other(rel, lines.of(externWord.FindStringIndex(code)[0]), externWhat(rel))
	}
}

func externWhat(rel string) string {
	if path.Ext(rel) == extRust {
		return "calls code written elsewhere (Rust extern block)"
	}

	return "calls code written elsewhere (extern block)"
}

func (r *codeReader) brought(rel, text, code string, lines *lineFinder) {
	eachMatch(includeUse, code, func(start, _ int) bool {
		if r.scripted || !includeBuilt.MatchString(text[start:]) {
			r.follow(rel, lines.of(start), includeFile.FindStringSubmatch(text[start:]))
		}

		return !r.outOfTime(rel)
	})

	if !strings.Contains(code, "path") {
		return
	}

	next := 0

	eachMatch(attrOpen, code, func(start, body int) bool {
		if start < next {
			return true
		}

		cut := code[start:min(len(code), start+maxAttribute)]
		next = max(start+groupEnd([]byte(cut), body-1-start), body)

		for _, key := range pathKeys(code[body:next]) {
			r.follow(rel, lines.of(start), pathValue.FindStringSubmatch(text[body+key[1]:]))
		}

		return !r.outOfTime(rel)
	})
}

const maxAttribute = 1 << 12

// An include of what a build script made, which only exists where one runs.
var includeBuilt = regexp.MustCompile(
	`^include\s*!\s*[({\[]\s*concat\s*!\s*[({\[]\s*env\s*!\s*[({\[]\s*"OUT_DIR"`,
)

func (r *codeReader) follow(rel string, line int, match []string) {
	name := strings.Join(match[min(1, len(match)):], "")
	if name == "" {
		r.miss(rel, line, "brings in a file whose name cannot be told")

		return
	}

	target := path.Join(path.Dir(rel), name)
	_, there := r.files[target]

	switch ext := path.Ext(target); {
	case !there:
		r.miss(rel, line, "brings in "+shown(name)+", which is not in this package")
	case ext != extRt && ext != extRust:
		r.miss(rel, line, "brings in "+shown(name)+", which is not read as source")
	default:
	}
}

type lineFinder struct {
	text     string
	at, line int
}

func newLineFinder(text string) *lineFinder { return &lineFinder{text: text, at: 0, line: 1} }

func (l *lineFinder) of(offset int) int {
	if offset < l.at {
		l.at, l.line = 0, 1
	}

	l.line += strings.Count(l.text[l.at:offset], "\n")
	l.at = offset

	return l.line
}

func printable(text string, limit int) string {
	out := make([]rune, 0, min(len(text), limit))

	for _, char := range text {
		if len(out) >= limit {
			return string(out) + ellipsis
		}

		switch {
		case unicode.IsSpace(char):
			out = append(out, ' ')
		case unicode.IsPrint(char) && char != utf8.RuneError:
			out = append(out, char)
		default:
		}
	}

	return string(out)
}

func cleaned(text string) string { return printable(strings.ReplaceAll(text, "\"", "'"), maxShown) }

func shown(text string) string { return "\"" + cleaned(text) + "\"" }

func (r *codeReader) result() Code {
	out := Code{
		Commands: nil, Foreign: nil, Unread: nil, Rules: BuildRules,
		MoreCommands: 0, MoreForeign: 0, MoreUnread: 0, Partial: false,
	}
	out.Commands = r.settle(nil, &r.commands, &out.MoreCommands)
	out.Foreign = r.settle(nil, &r.foreign, &out.MoreForeign)
	out.Unread = r.settle(r.gaveUp, &r.unread, &out.MoreUnread)
	out.Partial = len(r.gaveUp) > 0

	return out
}

type settled struct {
	from *found
	hit  Hit
}

func (r *codeReader) settle(first []found, list *kept, more *int) []Hit {
	all := make([]settled, 0, len(list.all))
	seen := map[hitKey]bool{}

	for idx := range list.all {
		one := &list.all[idx]
		hit := one.hit
		hit.Where = r.where(one)
		hit.File = printable(hit.File, maxFilePath)

		key := hitKey{file: hit.File, what: hit.What, step: hit.Step, line: hit.Line}
		if !seen[key] {
			seen[key] = true

			all = append(all, settled{from: one, hit: hit})
		}
	}

	slices.SortStableFunc(all, func(a, b settled) int {
		return cmp.Or(
			-cmp.Compare(a.hit.Where, b.hit.Where), cmp.Compare(a.hit.File, b.hit.File),
			cmp.Compare(a.hit.Line, b.hit.Line), cmp.Compare(a.hit.What, b.hit.What),
		)
	})

	cut := min(len(all), MaxHits-min(len(first), MaxHits))
	out := make([]Hit, 0, len(first)+cut)

	for idx := range first {
		hit := first[idx].hit
		hit.Where, hit.File = InLibrary, printable(hit.File, maxFilePath)
		out = append(out, hit)
	}

	for idx := range all[:cut] {
		out = append(out, r.finished(&all[idx]))
	}

	*more = list.more + len(all) - cut

	return out
}

type hitKey struct {
	file, what, step string
	line             int
}

func (r *codeReader) finished(one *settled) Hit {
	hit := one.hit
	slices.Sort(hit.Tags)
	hit.Tags = slices.Compact(hit.Tags)

	if hit.Step != "" || one.from.bzl != "" || one.from.target >= 0 {
		hit.Hash = r.hash(one.from)
	}

	return hit
}
