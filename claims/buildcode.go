package claims

import (
	"cmp"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// BuildRules changes with every change to what BuildCode finds, so that two readings compare.
const BuildRules = 1

// Where a hit stands: a library needs it, or it is only in the download.
const (
	InLibrary = "library"
	Elsewhere = "elsewhere"
)

const (
	// MaxHits is how many hits of a kind BuildCode gives.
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
	File string `json:"file"`
	What string `json:"what"`
	// Where is InLibrary or Elsewhere.
	Where string `json:"where"`
	// Step names the target, rule or macro of a command, the same in the next version.
	Step string `json:"step,omitempty"`
	// Hash changes when the step or a file it names does.
	Hash string   `json:"hash,omitempty"`
	Tags []string `json:"tags,omitempty"`
	Line int      `json:"line"`
}

// Code is what a package runs when it is built, what in it is not Rattle and what was not read.
//
//nolint:tagliatelle // the hub's contract is snake_case
type Code struct {
	Commands     []Hit `json:"commands"`
	Foreign      []Hit `json:"foreign"`
	Unread       []Hit `json:"unread"`
	Rules        int   `json:"rules"`
	MoreCommands int   `json:"more_commands,omitempty"`
	MoreForeign  int   `json:"more_foreign,omitempty"`
	MoreUnread   int   `json:"more_unread,omitempty"`
}

type codeReader struct {
	deadline time.Time
	// files are the regular files by their path from the root, with their sizes.
	files map[string]int64
	stars map[string]*starFile
	// digests are of the files that steps name.
	digests map[string][32]byte
	graph   buildGraph

	commands []found
	foreign  []found
	unread   []found

	root       string
	names      []string
	starBytes  int64
	readBytes  int64
	work       int
	late       bool
	allLibrary bool
}

// found is a hit before it is known whether a library needs it.
type found struct {
	// source, target and bzl say what decides that: a source file, a target or a .bzl file.
	source string
	bzl    string
	hit    Hit
	target int
}

// BuildCode reads the unpacked archive at root as text. It runs nothing and follows no link.
func BuildCode(root string) Code {
	reader := &codeReader{
		deadline:   time.Now().Add(readingTime),
		files:      map[string]int64{},
		stars:      map[string]*starFile{},
		digests:    map[string][32]byte{},
		graph:      newGraph(),
		commands:   nil,
		foreign:    nil,
		unread:     nil,
		root:       root,
		names:      nil,
		starBytes:  0,
		readBytes:  0,
		work:       0,
		late:       false,
		allLibrary: false,
	}

	reader.walk()
	reader.starlark()
	reader.resolve()
	reader.sources()

	return reader.result()
}

// miss notes what was not read. Only in a source file can a test be all that uses it.
func (r *codeReader) miss(file string, line int, what string) {
	one := plainFound(file, line, what)
	if ext := path.Ext(file); ext != extRt && ext != extRust {
		one.source = ""
	}

	r.unread = append(r.unread, one)
}

func plainFound(file string, line int, what string) found {
	return found{
		source: file, bzl: "", target: -1,
		hit: Hit{File: file, Line: line, What: what, Where: "", Step: "", Tags: nil, Hash: ""},
	}
}

func (r *codeReader) outOfTime(file string) bool {
	if !r.late && time.Now().After(r.deadline) {
		r.late, r.allLibrary = true, true
		r.miss(file, 0, "reading took too long, so this and what follows was not read")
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
			r.allLibrary = true
			r.miss(rel, 0, "too many files, so this and what follows was not read")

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

// open reads a whole file of at most limit bytes, or says why not.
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

// compiled names the kind of a compiled file by its first bytes, whatever it is called.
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

	// "MZ" alone could open a text.
	if strings.HasPrefix(string(head), "MZ") && slices.Contains(head, 0) {
		return "a compiled Windows file"
	}

	return ""
}

const cPlusPlus = "C++"

func otherLanguage(rel string) string {
	ext := path.Ext(rel)
	if ext == ".C" || ext == ".S" {
		ext = strings.ToLower(ext)
	}

	return map[string]string{
		".c": "C", ".h": "a C header", ".cc": cPlusPlus, ".cpp": cPlusPlus, ".cxx": cPlusPlus, ".c++": cPlusPlus,
		".hpp": "a C++ header", ".hh": "a C++ header", ".s": "assembly", ".asm": "assembly",
		".cu": "CUDA", ".cuh": "CUDA", ".m": "Objective-C", ".mm": "Objective-C++",
	}[ext]
}

// sources reads the files that are not build files.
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
	r.foreign = append(r.foreign, plainFound(rel, line, what))
}

func (r *codeReader) rust(rel string) {
	// Cargo's build script, which Bazel runs only when a target names it.
	if path.Base(rel) == "build.rs" && !r.graph.named(rel) {
		return
	}

	r.readBytes += r.files[rel]
	if r.readBytes > maxAllSource {
		r.miss(rel, 0, "too much source to read")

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
	// Lexing is slow, and without one of these words there is nothing to find.
	if !strings.Contains(text, wordExtern) && !strings.Contains(text, "include") &&
		!strings.Contains(text, "path") {
		return
	}

	code := []byte(rustBare(text))
	if strings.Contains(text, "test") {
		blankItems(code, cfgTest, readRust(text).braces)
		blankModules(code, onlyTest)
	}

	bare := string(code)
	lines := newLineFinder(bare)

	for _, at := range externs(bare) {
		r.other(rel, lines.of(at), "an extern block, which calls code from outside this source")
	}

	r.brought(rel, text, bare, lines)
}

// externs gives where foreign code is declared, as declaresForeign tells it.
func externs(code string) []int {
	var out []int

	if !strings.Contains(code, wordExtern) {
		return nil
	}

	for _, loc := range externWord.FindAllStringIndex(code, -1) {
		if !noImport.MatchString(code[loc[0]:]) {
			out = append(out, loc[0])
		}
	}

	if len(out) > 0 || !declaresForeign(code) {
		return out
	}

	return []int{externWord.FindStringIndex(code)[0]}
}

// brought says what include! and #[path] bring in that is not read as source.
func (r *codeReader) brought(rel, text, code string, lines *lineFinder) {
	for _, loc := range includeUse.FindAllStringIndex(code, -1) {
		r.follow(rel, lines.of(loc[0]), includeFile.FindStringSubmatch(text[loc[0]:]))
	}

	for next := 0; strings.Contains(code, "path"); {
		loc := attrOpen.FindStringIndex(code[next:])
		if loc == nil {
			return
		}

		start, body := next+loc[0], next+loc[1]
		next = groupEnd([]byte(code[:min(len(code), start+maxAttribute)]), body-1)
		next = max(next, body)

		for _, key := range pathKeys(code[body:next]) {
			r.follow(rel, lines.of(start), pathValue.FindStringSubmatch(text[body+key[1]:]))
		}
	}
}

// maxAttribute is far above the length of an attribute that sets a path.
const maxAttribute = 1 << 12

func (r *codeReader) follow(rel string, line int, match []string) {
	name := strings.Join(match[min(1, len(match)):], "")
	if name == "" {
		r.miss(rel, line, "brings in a file whose name cannot be told")

		return
	}

	target := path.Join(path.Dir(rel), name)
	_, there := r.files[target]

	if ext := path.Ext(target); !there || ext != extRt && ext != extRust {
		r.miss(rel, line, "brings in "+shown(name)+", which is not read as source")
	}
}

type lineFinder struct {
	text     string
	at, line int
}

func newLineFinder(text string) *lineFinder { return &lineFinder{text: text, at: 0, line: 1} }

// of counts on from the last offset, so that offsets in order cost one pass.
func (l *lineFinder) of(offset int) int {
	if offset < l.at {
		l.at, l.line = 0, 1
	}

	l.line += strings.Count(l.text[l.at:offset], "\n")
	l.at = offset

	return l.line
}

// printable drops what could hide or turn text around it, and cuts it.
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

// shown is text of a package as a hit quotes it.
func shown(text string) string {
	return "\"" + printable(strings.ReplaceAll(text, "\"", "'"), maxShown) + "\""
}

func (r *codeReader) result() Code {
	out := Code{
		Commands: nil, Foreign: nil, Unread: nil, Rules: BuildRules,
		MoreCommands: 0, MoreForeign: 0, MoreUnread: 0,
	}
	out.Commands = r.settle(r.commands, &out.MoreCommands)
	out.Foreign = r.settle(r.foreign, &out.MoreForeign)
	out.Unread = r.settle(r.unread, &out.MoreUnread)

	return out
}

// settle says where each hit stands, puts the library ones first and cuts the list.
func (r *codeReader) settle(all []found, more *int) []Hit {
	out := make([]Hit, 0, len(all))
	seen := map[string]bool{}

	for idx := range all {
		where := r.where(&all[idx])
		hit := all[idx].hit
		hit.Where = where
		hit.File = printable(hit.File, maxFilePath)
		slices.Sort(hit.Tags)
		hit.Tags = slices.Compact(hit.Tags)

		key := strings.Join([]string{hit.File, hit.What, hit.Step, strconv.Itoa(hit.Line)}, "\x00")
		if !seen[key] {
			seen[key] = true

			out = append(out, hit)
		}
	}

	slices.SortStableFunc(out, func(a, b Hit) int {
		return cmp.Or(
			-cmp.Compare(a.Where, b.Where), cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line), cmp.Compare(a.What, b.What),
		)
	})

	*more = max(0, len(out)-MaxHits)

	return out[:len(out)-*more]
}
