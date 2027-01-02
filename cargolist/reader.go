package cargolist

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/manifest"
)

type source struct {
	files                          map[string][]byte
	full, short, version, checksum string
	meta                           manifest.Manifest
}

type translation struct {
	files  map[string][]byte
	crates []string
}

const (
	rulesModule   = "@rattle//bazel:rules.bzl"
	libraryRule   = "rattle_library"
	wordInclude   = "include"
	wordDep       = "bazel_dep"
	libraryLabel  = "@rattle//library/"
	programSuffix = "_main"
	maxCrateName  = 64
	maxSetting    = 1 << 20
	keyName       = "name"
	keyPath       = "path"
	keyDeps       = "deps"
	keyTestDeps   = "test_deps"
	keyCrates     = "crates"
	keySources    = "srcs"
	keyRoot       = "root"
	keyCDeps      = "cc_deps"
	keyRustDeps   = "rust_deps"
	buildShort    = "BUILD"
	moduleFile    = "MODULE.bazel"
	repoFile      = "REPO.bazel"
	ignoreFile    = ".bazelignore"
	rattleName    = "rattle"
	stdName       = "std"
	dirSources    = "src"
	dirSpecs      = "specs"
	dirLemmas     = "lemmas"
	dirProofs     = "proofs"
	proofExt      = ".antt"
	libRattle     = "src/lib.rt"
	libRust       = "src/lib.rs"
)

var (
	crateNames = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	devices    = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com\d|lpt\d|conin\$|conout\$)$`)
)

func releaseLibrary(name string) bool {
	return slices.Contains(
		strings.Fields("access alloc arena bump core global gpu heap os std"),
		name,
	)
}

func stdCrate(name string) bool {
	return slices.Contains(strings.Fields("access alloc core global heap os std"), name)
}

type target struct {
	args    map[string]any
	library bool
}

type build struct {
	files    map[string][]byte
	packages map[string]map[string]target
	crates   map[string]map[string]any
	folders  map[string]string
	used     map[string]string
}

func readBuild(src *source) (translation, error) {
	reading := &build{
		files:    src.files,
		packages: map[string]map[string]target{},
		crates:   map[string]map[string]any{},
		folders:  map[string]string{},
		used:     map[string]string{},
	}

	var err error

	if src.files[rattleFile] != nil {
		err = reading.ownCrates(src)
	} else {
		err = reading.buildCrates(src.full)
	}

	if err != nil {
		return translation{}, err
	}

	if len(reading.crates) == 0 {
		return translation{}, hold(RowLibrary, "it has no rattle_library")
	}

	err = checkSources(src.files, reading.folders)
	if err != nil {
		return translation{}, err
	}

	return reading.translation(src)
}

func (b *build) translation(src *source) (translation, error) {
	text, err := encode(map[string]any{
		keyName: src.short, kindVersion: src.version, keyCrates: b.crates,
	})
	if err != nil {
		return translation{}, err
	}

	files := map[string][]byte{}

	var left []string

	for name, data := range src.files {
		switch {
		case strings.EqualFold(name, addedNotice):
			return translation{}, hold(RowFileName, "it already has a file "+addedNotice)
		case bazelFile(name):
			left = append(left, name)
		default:
			files[name] = data
		}
	}

	slices.Sort(left)
	files[rattleFile], files[addedNotice] = text, generalNotice(src, left)

	return translation{files: files, crates: slices.Sorted(maps.Keys(b.crates))}, nil
}

// The folders that Bazel does not look into.
func ignored(files map[string][]byte) []string {
	var out []string

	for line := range strings.Lines(string(files[ignoreFile])) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, path.Clean(line))
		}
	}

	return out
}

func under(folders []string, folder string) bool {
	return slices.ContainsFunc(folders, func(one string) bool {
		return folder == one || strings.HasPrefix(folder, one+"/")
	})
}

// The build files that Bazel reads.
func (b *build) buildFiles() []string {
	skipped := ignored(b.files)

	return slices.DeleteFunc(slices.Sorted(maps.Keys(b.files)), func(name string) bool {
		base := path.Base(name)

		return base != buildFile && base != buildShort || under(skipped, path.Dir(name))
	})
}

func (b *build) buildCrates(full string) error {
	if bytes.Contains(b.files[repoFile], []byte("ignore_directories")) {
		return hold(RowBuildFile, "REPO.bazel ignores folders")
	}

	for _, name := range b.buildFiles() {
		folder := path.Dir(name)
		if b.packages[folder] != nil {
			return hold(RowBuildFile, "two build files for "+folder)
		}

		// A file that never names the rule has no library, so what else it says does not matter.
		err := b.readPackage(folder, b.files[name])
		if err != nil && bytes.Contains(b.files[name], []byte(libraryRule)) {
			return err
		}
	}

	err := checkModule(b.files[moduleFile])
	if err != nil {
		return err
	}

	for _, folder := range slices.Sorted(maps.Keys(b.packages)) {
		err = b.libraries(full, folder)
		if err != nil {
			return err
		}
	}

	return b.programs()
}

func (b *build) readPackage(folder string, data []byte) error {
	targets := map[string]target{}
	b.packages[folder] = targets

	calls, err := parseBuild(data)
	if err != nil {
		return hold(
			RowBuildFile,
			"the build file of "+folder+" is not only calls with literal values",
		)
	}

	loads := map[string][2]string{}

	for _, one := range calls {
		switch one.name {
		case "load":
			err = readLoad(loads, one.args)
		case "exports_files", "licenses":
		case "package":
			err = readDefaults(one.args)
		default:
			err = readTarget(targets, loads, one)
		}

		if err != nil {
			return err
		}
	}

	return nil
}

func readLoad(loads map[string][2]string, args []argument) error {
	texts := make([]string, len(args))

	for index, one := range args {
		text, isText := one.value.(string)
		if !isText || index == 0 && one.name != "" {
			return hold(RowBuildFile, "a load that is not of texts")
		}

		texts[index] = text
	}

	for index := 1; index < len(args); index++ {
		err := bindLoad(loads, texts[0], texts[index], args[index].name)
		if err != nil {
			return err
		}
	}

	return nil
}

func bindLoad(loads map[string][2]string, module, symbol, local string) error {
	if local == "" {
		local = symbol
	}

	_, twice := loads[local]
	renamed := module == rulesModule && symbol == libraryRule && local != libraryRule

	if twice || renamed {
		return hold(RowBuildFile, "a load binds "+local+" twice or renames rattle_library")
	}

	loads[local] = [2]string{module, symbol}

	return nil
}

func readDefaults(args []argument) error {
	for _, one := range args {
		if !slices.Contains(
			[]string{"default_visibility", "default_applicable_licenses", "licenses"}, one.name,
		) {
			return hold(RowSetting, "package() sets "+one.name)
		}
	}

	return nil
}

func readTarget(targets map[string]target, loads map[string][2]string, one call) error {
	args := map[string]any{}

	for _, arg := range one.args {
		if _, twice := args[arg.name]; twice || arg.name == "" {
			return hold(RowBuildFile, one.name+" has an argument twice or without a name")
		}

		args[arg.name] = arg.value
	}

	if one.name == libraryRule {
		from, loaded := loads[libraryRule]
		if !loaded {
			return hold(RowBuildFile, "rattle_library is not loaded")
		}

		if from != [2]string{rulesModule, libraryRule} {
			return hold(RowForeignCode, "rattle_library is not the one of "+rulesModule)
		}
	}

	name, ok := args[keyName].(string)
	if !ok {
		if one.name == libraryRule {
			return hold(RowBuildFile, "a rattle_library without a name")
		}

		return nil
	}

	if _, twice := targets[name]; twice {
		return hold(RowBuildFile, "two targets are named "+name)
	}

	targets[name] = target{args: args, library: one.name == libraryRule}

	return nil
}

// @rattle has to be the module rattle as it is.
func checkModule(data []byte) error {
	if data == nil {
		return nil
	}

	tokens, err := lex(data)
	if err != nil {
		return hold(RowBuildFile, "MODULE.bazel is not read")
	}

	scan := &moduleScan{tokens: tokens, depends: false}

	// A call is read up to its end, so the time grows with the depth of the calls around it.
	depth := 0

	for i := range tokens {
		depth = max(depth+nesting(tokens[i]), 0)
		if depth > maxNesting {
			return hold(RowBuildFile, "MODULE.bazel is nested too deeply")
		}
	}

	for i := range tokens {
		err = scan.token(i)
		if err != nil {
			return err
		}
	}

	if !scan.depends {
		return hold(RowForeignCode, "MODULE.bazel has no bazel_dep of rattle")
	}

	return nil
}

type moduleScan struct {
	tokens  []token
	depends bool
}

func (m *moduleScan) token(pos int) error {
	one := m.tokens[pos]
	if one.text == "**" && one.kind == kindMark {
		return hold(RowForeignCode, "MODULE.bazel unpacks arguments")
	}

	if one.kind != kindWord {
		return nil
	}

	called := m.tokens[pos+1].kind == kindMark && m.tokens[pos+1].text == "("
	if refusedUse(one.text, called) {
		return hold(RowForeignCode, "MODULE.bazel uses "+one.text)
	}

	if !called {
		return nil
	}

	return m.call(pos+1, one.text)
}

// A word that could bind @rattle to something else in a way the scan does not follow.
func refusedUse(word string, called bool) bool {
	if word == wordInclude {
		return true
	}

	return !called &&
		(word == "use_repo_rule" || word == wordDep || strings.HasSuffix(word, "_override"))
}

func (m *moduleScan) arguments(open int) map[string]token {
	found := map[string]token{}
	depth := 0

	for pos := open; pos < len(m.tokens)-1; pos++ {
		one := m.tokens[pos]
		depth += nesting(one)

		switch {
		case depth == 1 && one.kind == kindWord && m.assigns(pos):
			found[one.text] = m.value(pos)
		case one.kind == kindString && one.text == rattleName:
			found[rattleName] = one
		default:
		}

		if depth == 0 {
			break
		}
	}

	return found
}

func nesting(one token) int {
	switch {
	case one.kind != kindMark:
		return 0
	case one.text == "(" || one.text == "[" || one.text == "{":
		return 1
	case one.text == ")" || one.text == "]" || one.text == "}":
		return -1
	default:
		return 0
	}
}

func (m *moduleScan) assigns(pos int) bool {
	next := m.tokens[pos+1]

	return next.kind == kindMark && next.text == "=" && pos+2 < len(m.tokens)
}

// The value after the name at this place, or no text when it is not one token.
func (m *moduleScan) value(pos int) token {
	value := m.tokens[pos+2]

	after := m.tokens[min(pos+2+1, len(m.tokens)-1)].text
	if after != "," && after != ")" {
		return token{kind: kindMark, text: ""}
	}

	return value
}

func (m *moduleScan) call(open int, name string) error {
	args := m.arguments(open)
	refuse := hold(RowForeignCode, "MODULE.bazel changes what @rattle is, in "+name)

	for _, key := range []string{keyName, "repo_name", "module_name"} {
		if value, set := args[key]; set && value.kind != kindString {
			return refuse
		}
	}

	if m.changesRattle(name, args) {
		return refuse
	}

	return nil
}

func (m *moduleScan) changesRattle(name string, args map[string]token) bool {
	isRattle := func(key string) bool { return args[key].text == rattleName }

	switch {
	case strings.HasSuffix(name, "_override"):
		return isRattle("module_name") || args["module_name"].kind != kindString
	case name == wordDep:
		return m.dependency(args)
	case name == "use_repo":
		_, mentions := args[rattleName]

		return mentions
	default:
		return isRattle(keyName) || isRattle("repo_name")
	}
}

func (m *moduleScan) dependency(args map[string]token) bool {
	alias, renamed := args["repo_name"]
	if args[keyName].text != rattleName {
		return alias.text == rattleName
	}

	m.depends = true

	return renamed && alias.text != rattleName
}

func (b *build) libraries(full, folder string) error {
	targets := b.packages[folder]

	for _, name := range slices.Sorted(maps.Keys(targets)) {
		if !targets[name].library {
			continue
		}

		err := checkCrateName(full, name)
		if err != nil {
			return err
		}

		if b.crates[name] != nil {
			return hold(RowName, "two libraries are named "+name)
		}

		err = b.free(name, folder)
		if err != nil {
			return err
		}

		made, err := b.library(folder, targets[name].args)
		if err != nil {
			return err
		}

		b.add(name, folder, made)
	}

	return nil
}

// More crates than this cannot be named in a line.
const maxCrates = maxLine / 4

func (b *build) free(name, folder string) error {
	if other, used := b.used[folder]; used {
		return hold(RowLayout, name+" and "+other+" share the folder "+folder)
	}

	if len(b.crates) >= maxCrates {
		return hold(RowSize, "the line would be over 4 KiB")
	}

	return nil
}

func (b *build) add(name, folder string, made map[string]any) {
	b.crates[name], b.folders[name], b.used[folder] = made, folder, name
}

func checkCrateName(full, name string) error {
	prefix := crateName(full) + "___"

	if !crateNames.MatchString(name) || len(name) > maxCrateName || devices.MatchString(name) ||
		stdCrate(name) || strings.Contains(name, "___") && !strings.HasPrefix(name, prefix) {
		return hold(RowName, name+" is not a legal crate name")
	}

	return nil
}

func inFolder(folder, name string) string {
	return path.Join(folder, name)
}

func (b *build) library(folder string, args map[string]any) (map[string]any, error) {
	roots := []string{}

	for _, root := range []string{libRattle, libRust} {
		if b.files[inFolder(folder, root)] != nil {
			roots = append(roots, root)
		}
	}

	if len(roots) != 1 {
		return nil, hold(RowLayout, folder+" has not exactly one of src/lib.rt and src/lib.rs")
	}

	made := map[string]any{keyPath: folder, keyDeps: []string{}}

	for _, key := range slices.Sorted(maps.Keys(args)) {
		err := b.attribute(made, folder, roots[0], key, args[key])
		if err != nil {
			return nil, err
		}
	}

	return made, nil
}

func (b *build) attribute(made map[string]any, folder, root, key string, value any) error {
	switch key {
	case keyName, "visibility", "tags":
	case keyCDeps, keyRustDeps, keyRoot, keySources, dirSpecs, dirProofs:
		return b.unsaid(folder, root, key, value)
	case keyDeps, keyTestDeps:
		crates, err := b.deps(folder, value)
		if err != nil {
			return err
		}

		made[key] = crates
	default:
		if !settingOK(key, value) {
			return hold(RowSetting, "a library sets "+key)
		}

		made[key] = value
	}

	return nil
}

// Attributes that Rattle.json cannot say, so they may only say what is so without them.
func (b *build) unsaid(folder, root, key string, value any) error {
	switch {
	case key == keyCDeps || key == keyRustDeps:
		if value != nil {
			return hold(RowForeignCode, "a library has "+key)
		}
	case key == keyRoot:
		if value != root && value != ":"+root {
			return hold(RowLayout, "the root of a library is not "+root)
		}
	case !sameFiles(value, b.defaults(folder, key)):
		return hold(RowSetting, key+" is not the macro's default")
	default:
	}

	return nil
}

func (b *build) defaults(folder, key string) []string {
	var found []string

	for name := range b.files {
		rel, inside := below(folder, name)
		if inside && byDefault(key, rel) {
			found = append(found, rel)
		}
	}

	return found
}

// Whether the macro takes this file into the attribute on its own.
func byDefault(key, rel string) bool {
	top, _, _ := strings.Cut(rel, "/")
	proof := path.Ext(rel) == proofExt

	switch key {
	case keySources:
		return top == dirSources
	case dirSpecs:
		return proof && (top == dirSpecs || top == dirLemmas)
	default:
		return proof && top == dirProofs
	}
}

func sameFiles(value any, want []string) bool {
	list, allTexts := texts(value)
	slices.Sort(list)
	slices.Sort(want)

	return allTexts && slices.Equal(list, want)
}

func texts(value any) ([]string, bool) {
	list, isList := value.([]any)
	out := make([]string, 0, len(list))

	for _, one := range list {
		text, isText := one.(string)
		if !isText {
			return nil, false
		}

		out = append(out, text)
	}

	return out, isList
}

func settingOK(key string, value any) bool {
	switch key {
	case "axioms", "unproved", "unproved_tests":
		return plainTexts(value)
	case "const_eval", "large", "sliced":
		_, isBool := value.(bool)

		return isBool
	case "proof_megabytes", "threads":
		return plainCount(value)
	default:
		return false
	}
}

func plainTexts(value any) bool {
	list, allTexts := texts(value)

	return allTexts && !slices.ContainsFunc(list, func(text string) bool {
		return strings.ContainsFunc(text, func(char rune) bool {
			return char < ' ' || char == '"' || char == '\\' || char == 0x7f
		})
	})
}

// A build file gives a whole number, Rattle.json a float.
func plainCount(value any) bool {
	number, isNumber := value.(int)
	if float, isFloat := value.(float64); isFloat {
		number, isNumber = int(float), float == float64(int(float))
	}

	return isNumber && number >= 1 && number <= maxSetting
}

func (b *build) deps(folder string, value any) ([]string, error) {
	labels, allTexts := texts(value)
	if !allTexts {
		return nil, hold(RowBuildFile, "deps is not a list of texts")
	}

	out := make([]string, 0, len(labels))

	for _, label := range labels {
		name, err := b.dep(folder, label)
		if err != nil {
			return nil, err
		}

		if slices.Contains(out, name) {
			return nil, hold(RowBuildFile, "deps names "+name+" twice")
		}

		out = append(out, name)
	}

	return out, nil
}

type labelParts struct {
	pack, name string
}

func split(folder, label string) (labelParts, bool) {
	pack, name, colon := strings.Cut(label, ":")

	switch absolute, rooted := strings.CutPrefix(pack, "//"); {
	case rooted:
		pack = absolute
		if !colon {
			name = path.Base(pack)
		}

		if pack == "" {
			pack = "."
		}
	case colon && pack == "":
		pack = folder
	case !colon && !strings.Contains(label, "/"):
		pack, name = folder, label
	default:
		return labelParts{pack: "", name: ""}, false
	}

	return labelParts{pack: pack, name: name}, name != "" && inside(pack)
}

// Whether a folder is written plainly and does not leave the package.
func inside(folder string) bool {
	return path.Clean(folder) == folder && folder != ".." &&
		!strings.HasPrefix(folder, "../") && !strings.HasPrefix(folder, "/")
}

func releaseDep(label string) (string, bool) {
	rest, prefixed := strings.CutPrefix(label, libraryLabel)
	name, target, colon := strings.Cut(rest, ":")

	return name, prefixed && releaseLibrary(name) && (!colon || target == name)
}

func (b *build) dep(folder, label string) (string, error) {
	if strings.HasPrefix(label, "@") {
		name, known := releaseDep(label)
		if !known || strings.HasPrefix(label, "@@") {
			return "", hold(RowNeedsPackage, "it names "+label)
		}

		return name, b.notShadowed(name)
	}

	parts, read := split(folder, label)
	if !read {
		return "", hold(RowBuildFile, "the label "+label+" is not read")
	}

	found, there := b.packages[parts.pack][parts.name]

	switch {
	case !there:
		return "", hold(RowBuildFile, "the label "+label+" names no rule of a build file")
	case !found.library:
		return "", hold(RowForeignCode, label+" is not a rattle_library")
	default:
		return parts.name, nil
	}
}

// A crate of the package wins over a library of the release with its name.
func (b *build) notShadowed(name string) error {
	for _, targets := range b.packages {
		if targets[name].library {
			return hold(RowName, "a library has the name of the release's "+name)
		}
	}

	return nil
}

// cargo rattle makes the crate NAME_main of a folder with a library and a program.
func (b *build) programs() error {
	for _, name := range slices.Sorted(maps.Keys(b.folders)) {
		folder := b.folders[name]
		program := b.files[inFolder(folder, "src/main.rt")] != nil ||
			b.files[inFolder(folder, "src/main.rs")] != nil

		if program && b.crates[name+programSuffix] != nil {
			return hold(RowName, name+programSuffix+" is also the program of "+name)
		}
	}

	return nil
}

func objectOf(data []byte) (map[string]any, error) {
	var out map[string]any

	decoder := json.NewDecoder(bytes.NewReader(data))

	err := decoder.Decode(&out)

	_, more := decoder.Token()

	if err != nil || out == nil ||
		more != io.EOF {
		return nil, hold(RowBuildFile, "Rattle.json is not one JSON object")
	}

	return out, nil
}

func (b *build) ownCrates(src *source) error {
	top, err := objectOf(src.files[rattleFile])
	if err != nil {
		return err
	}

	err = ownKeys(top)
	if err != nil {
		return err
	}

	crates, isObject := top[keyCrates].(map[string]any)
	if !isObject {
		return hold(RowBuildFile, "Rattle.json has no crates")
	}

	libraries := 0

	for _, name := range slices.Sorted(maps.Keys(crates)) {
		isLibrary, err := b.ownCrate(src.full, name, crates)
		if err != nil {
			return err
		}

		if isLibrary {
			libraries++
		}
	}

	if libraries == 0 {
		return hold(RowLibrary, "Rattle.json names no library")
	}

	return b.programs()
}

func ownKeys(top map[string]any) error {
	for _, key := range slices.Sorted(maps.Keys(top)) {
		switch key {
		case keyName, kindVersion, keyCrates:
		case "requires", "packages":
			return hold(RowNeedsPackage, "Rattle.json has "+key)
		default:
			return hold(RowSetting, "Rattle.json has "+key)
		}
	}

	return nil
}

func (b *build) ownCrate(full, name string, crates map[string]any) (bool, error) {
	err := checkCrateName(full, name)
	if err != nil {
		return false, err
	}

	entry, isObject := crates[name].(map[string]any)
	if !isObject {
		return false, hold(RowBuildFile, "a crate of Rattle.json is not an object")
	}

	folder, err := folderOf(name, entry)
	if err != nil {
		return false, err
	}

	err = b.free(name, folder)
	if err != nil {
		return false, err
	}

	library, err := b.roots(name, folder)
	if err != nil {
		return false, err
	}

	b.add(name, folder, entry)

	return library, ownSettings(entry, crates)
}

func folderOf(name string, entry map[string]any) (string, error) {
	value, set := entry[keyPath]
	if !set {
		return ".", nil
	}

	folder, isText := value.(string)
	if !isText || folder != path.Clean(folder) || strings.HasPrefix(folder, "..") ||
		strings.HasPrefix(folder, "/") || strings.Contains(folder, "\\") {
		return "", hold(RowLayout, "the path of "+name+" is not a folder of the package")
	}

	return folder, nil
}

// Whether the crate is a library, by the files that are there.
func (b *build) roots(name, folder string) (bool, error) {
	found := map[string]bool{}

	for _, root := range []string{"lib", "main"} {
		asRattle := b.files[inFolder(folder, "src/"+root+".rt")] != nil
		asRust := b.files[inFolder(folder, "src/"+root+".rs")] != nil

		if asRattle && asRust {
			return false, hold(RowLayout, folder+" has src/"+root+" twice")
		}

		found[root] = asRattle || asRust
	}

	if !found["lib"] && !found["main"] {
		return false, hold(RowLayout, name+" has no src/lib and no src/main")
	}

	return found["lib"], nil
}

func ownSettings(entry, crates map[string]any) error {
	for _, key := range slices.Sorted(maps.Keys(entry)) {
		switch key {
		case keyPath:
		case keyDeps, keyTestDeps:
			names, allTexts := texts(entry[key])
			if !allTexts {
				return hold(RowBuildFile, key+" of Rattle.json is not a list of texts")
			}

			for _, dep := range names {
				if crates[dep] == nil && !releaseLibrary(dep) {
					return hold(RowNeedsPackage, "Rattle.json names "+dep)
				}
			}
		default:
			if !settingOK(key, entry[key]) {
				return hold(RowSetting, "Rattle.json sets "+key)
			}
		}
	}

	return nil
}
