package claims

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxName      = 200
	maxSays      = 200
	maxStatement = 2000
	rootModule   = "lib"
	mainModule   = "main"
	kindRequires = "requires"
	kindEnsures  = "ensures"
	ellipsis     = "..."
	cutShort     = "the statement is longer and is cut here"
	unfit        = ", when all that it requires holds"

	givenBounds = "only where the methods of type bounds do the same"
	givenTrait  = "only where the methods of the trait and its supertraits do the same"
	onlyPolls   = "an async fn ends each poll, but may never be ready"
)

var (
	lemmaStart = regexp.MustCompile(
		`^pub\s+(?:abbrev\s+)?((?:«[^»]*»|[^\s\p{Z}(){}⦃⦄;,@"«»])+)` +
			`(?:\s+|\s*\{[^{}]*\}\s*):((?:[\s(){}⦃⦄.;,@"«].*)?)$`,
	)
	moduleLine = regexp.MustCompile(`^\s*(?:module|(?:pub\s+)?mod)(?:[\s({\[]|⦃|$)`)
	processor  = regexp.MustCompile(`^"([\w.+-]{1,64})"`)
	anttPart   = regexp.MustCompile(`[(){}⦃⦄]|[^\s(){}⦃⦄.;,@"«»]+`)
	gap        = regexp.MustCompile(`[ \t]*\x00[ \t\x00]*`)
)

type clause struct {
	kind string
	name string
	body string
	star bool
}

type function struct {
	name   string
	within string
	// processor is the literal that an asm fn names, with its quotes.
	processor string
	marks     []string
	clauses   []clause
	at        int
	body      bool

	partial  bool
	test     bool
	mayRun   bool
	mayPanic bool
	spec     bool
	async    bool
	// bounded says that a type bound around or in its head may bring methods.
	bounded bool
}

type origin struct {
	module string
	status string
	scope  string
}

func SourceProperties(dir, crate string, assumed, unproved []string) []Property {
	return SourcePropertiesFS(os.DirFS(dir), ".", crate, assumed, unproved)
}

func sourced(dir string, pkg *target) *collection {
	return sourcedFS(os.DirFS(dir), ".", pkg)
}

func sourcedFS(fsys fs.FS, dir string, pkg *target) *collection {
	into := &collection{
		seen: newDistinct(), said: "", props: nil, modules: nil, from: nil, again: nil,
		warnings: nil,
	}
	fromCode(fsys, dir, pkg, into)
	fromLemmas(fsys, dir, pkg.library, into)

	if len(pkg.axioms) > 0 {
		into.assuming("assumes " + strings.Join(pkg.axioms, ", "))
	}

	return into
}

// collection holds distinct properties, one past the cap at most, so that encoding refuses them.
type collection struct {
	seen distinct
	// said is the last Says that was made valid, which all ensures of a function share.
	said    string
	props   []Property
	modules moduleNames
	// from is the last function that gave each property.
	from []*function
	// again has the place of a property for each further function that gives it, one past the cap at
	// most.
	again []int
	// warnings say where a source could not be read to its end.
	warnings []string
}

func (c *collection) full() bool {
	return len(c.props) > MaxProperties
}

// assuming ends every scope with the axioms. They come last, so that a long list is joined once for
// each distinct scope and never for each function.
func (c *collection) assuming(axioms string) {
	axioms = strings.ToValidUTF8(axioms, string(utf8.RuneError))
	joined := map[string]string{}

	for idx := range c.props {
		own := c.props[idx].Scope

		whole, found := joined[own]
		if !found {
			whole = also(own, axioms)
			joined[own] = whole
		}

		c.props[idx].Scope = whole
	}
}

func (c *collection) add(prop *Property, module string, from *function) {
	if c.full() {
		return
	}

	for _, text := range []*string{&prop.Name, &prop.Covers, &prop.Statement, &prop.Scope} {
		*text = strings.ToValidUTF8(*text, string(utf8.RuneError))
	}

	if prop.Says != c.said {
		prop.Says = strings.ToValidUTF8(prop.Says, string(utf8.RuneError))
		c.said = prop.Says
	}

	key := c.seen.key(prop)
	if at, found := c.seen.met[key]; found {
		if c.from[at] != from && len(c.again) <= MaxProperties {
			c.from[at], c.again = from, append(c.again, at)
		}

		return
	}

	c.seen.met[key] = len(c.props)
	c.props, c.modules = append(c.props, *prop), append(c.modules, module)
	c.from = append(c.from, from)
}

func fromCode(fsys fs.FS, dir string, pkg *target, into *collection) {
	sources, unread := reachable(fsys, dir, pkg.root, pkg.features)
	held := filesIn(fsys, path.Join(dir, "src"), ".rt", ".rs")
	open := leftOut(sources, pkg.open, len(pkg.open), held)
	// Rattle adds unproved_tests only to NAME.tests, so it reaches no more than the #[test] functions.
	inTests := leftOut(sources, pkg.unproved, len(pkg.open), held)

	var left spared

	left.unread = unread || callsUnread(sources)

	for _, one := range sources {
		left.add(&one.spared)
	}

	for _, rel := range held {
		one, compiles := sources[rel]
		if !compiles {
			continue
		}

		if one.why != "" {
			into.warnings = append(into.warnings, fmt.Sprintf(
				"%s line %d: %s", quoted("src/"+rel, quotedPath), one.line, one.why,
			))
		}

		from := origin{
			module: modulePath(pkg.library, rel),
			status: statusProved,
			scope:  "",
		}
		if open[rel] {
			from.status = statusAssumed
		}

		if strings.TrimSuffix(rel, path.Ext(rel)) == rootModule {
			root := from
			if len(pkg.open) > 0 {
				root.status = statusAssumed
			}

			crateMarks(one.marks, root, &left, into)
		}

		fileProperties(rel, one, from, inTests, into)
	}
}

func fileProperties(
	rel string,
	one *source,
	from origin,
	inTests map[string]bool,
	into *collection,
) {
	for _, item := range one.functions {
		at := from
		if item.test && inTests[rel] {
			at.status = statusAssumed
		}

		functionProperties(item, at, into)
	}
}

// crateMarks claims the marks of the crate, which only its root can carry.
func crateMarks(marks []string, from origin, left *spared, into *collection) {
	for _, mark := range marks {
		if claimedMark(mark) {
			from.scope = also(left.except(mark), left.under(mark), left.given(mark))
			prop := markProperty("crate", mark, from)
			into.add(&prop, from.module, nil)
		}
	}
}

func claimedMark(mark string) bool { return mark == markTotal || mark == markPanics }

func fromLemmas(fsys fs.FS, dir, crate string, into *collection) {
	for _, rel := range filesIn(fsys, path.Join(dir, "lemmas"), ".antt") {
		raw, err := fs.ReadFile(fsys, path.Join(dir, "lemmas", rel))
		if err != nil || into.full() {
			continue
		}

		// The build of a library leaves out antt's ForTests modules, so it proves nothing in them.
		if slices.Contains(strings.Split(strings.TrimSuffix(rel, ".antt"), "/"), "ForTests") {
			continue
		}

		module := modulePath(crate, "lemmas/"+rel)

		for _, lemma := range lemmas(string(raw)) {
			lemma.Covers = clip(module+"::"+lemma.Name, maxName)
			lemma.Status = statusProved
			into.add(&lemma, module, nil)
		}
	}
}

func moduleTree(sources map[string]*source) modules {
	below := make(map[string][]string, len(sources))
	files := map[string]bool{"": true}

	for rel := range sources {
		module := strings.TrimPrefix(modulePath("", rel), "::")
		parts := strings.Split(module, "::")

		for idx := range parts {
			name := strings.Join(parts[:idx+1], "::")
			below[rel] = append(below[rel], name)
		}

		files[module] = true
	}

	return modules{below: below, files: files}
}

type moduleNames []string

type modules struct {
	below map[string][]string
	files map[string]bool
}

// Rattle names a module by its path with "-" between the parts.
func fileModules(rels []string) map[string]bool {
	files := map[string]bool{"": true}
	for _, rel := range rels {
		files[strings.TrimPrefix(modulePath("", rel), "::")] = true
	}

	return files
}

func leftOut(
	sources map[string]*source,
	unproved []string,
	own int,
	held []string,
) map[string]bool {
	tree := moduleTree(sources)
	whole, inline := map[string]bool{}, map[string]bool{}
	onDisk := fileModules(held)

	for idx, name := range unproved {
		module := strings.ReplaceAll(name, "-", "::")
		whole[module] = true

		// The library's build never leaves out unproved_tests, so a file only the tests compile marks nothing.
		files := tree.files
		if idx >= own {
			files = onDisk
		}

		if files[module] {
			continue
		}

		for !files[module] {
			module = module[:max(strings.LastIndex(module, "::"), 0)]
		}

		inline[module] = true
	}

	out := make(map[string]bool, len(sources))

	for rel, names := range tree.below {
		out[rel] = inline[names[len(names)-1]] ||
			slices.ContainsFunc(names, func(name string) bool { return whole[name] })
	}

	return out
}

// distinct tells properties apart. Many can share one long Says or Scope, so a map of whole
// properties would hash it for each of them.
type distinct struct {
	met         map[identity]int
	texts       map[string]int
	says, scope numbered
}

type numbered struct {
	text   string
	number int
}

type identity struct {
	rest        Property
	says, scope int
}

func newDistinct() distinct {
	return distinct{
		met:   map[identity]int{},
		texts: map[string]int{"": 0},
		says:  numbered{text: "", number: 0},
		scope: numbered{text: "", number: 0},
	}
}

func (d *distinct) key(prop *Property) identity {
	rest := *prop
	rest.Says, rest.Scope = "", ""

	return identity{
		rest: rest, says: d.number(&d.says, prop.Says), scope: d.number(&d.scope, prop.Scope),
	}
}

func (d *distinct) number(last *numbered, text string) int {
	if text == last.text {
		return last.number
	}

	number, found := d.texts[text]
	if !found {
		number = len(d.texts)
		d.texts[text] = number
	}

	*last = numbered{text: text, number: number}

	return number
}

// qualify drops repeated properties and tells apart the names that two of them share. Those at the
// places in again come once more after all others, so that no other name moves. It also gives the
// names without a module of those that the module made too long.
func qualify(props []Property, modules []string, again []int) ([]Property, plainNames) {
	seen := newDistinct()
	uses := make(map[string]int, len(props))

	for _, prop := range props {
		key := seen.key(&prop)
		if _, found := seen.met[key]; !found {
			seen.met[key] = -1
			uses[prop.Name]++
		}
	}

	out := make([]Property, 0, len(seen.met))
	plain := make([]naming, 0, len(seen.met))
	places := make([]int, len(props))

	for idx, prop := range props {
		key := seen.key(&prop)
		if at := seen.met[key]; at >= 0 {
			places[idx] = at

			continue
		}

		places[idx], seen.met[key] = len(out), len(out)

		plain = append(plain, naming{module: modules[idx], name: prop.Name, of: len(out)})

		if uses[prop.Name] > 1 {
			prop.Name = clip(modules[idx]+"::"+prop.Name, maxName)
		}

		out = append(out, prop)
	}

	numberAll(out)

	for idx, at := range again {
		again[idx] = places[at]
	}

	first := len(out)
	out = repeated(out, again)

	for _, at := range again[:len(out)-first] {
		plain = append(plain, plain[at])
	}

	return out, ownNames(out, plain)
}

// plainNames holds the names of properties before their module was put in front, by the final name.
type plainNames map[string]string

// naming is the name of a property before its module was put in front. A repeat is of another place.
type naming struct {
	module string
	name   string
	of     int
}

type meaning struct {
	covers string
	name   string
}

// ownNames gives the plain name of each property whose name the module made too long, by that
// name. One that could mean another property of its library too, proved or not, has none.
func ownNames(props []Property, plain []naming) plainNames {
	places := map[string][]int{}

	for idx := range plain {
		library, _, _ := strings.Cut(plain[idx].module, "::")
		places[library] = append(places[library], idx)
	}

	own := plainNames{}

	for _, among := range places {
		ownAmong(props, plain, among, own)
	}

	return own
}

func ownAmong(props []Property, plain []naming, among []int, own plainNames) {
	alone := namesAlone(plain, among)
	meant := map[meaning]int{}

	for _, place := range among {
		meant[meaning{covers: props[place].Covers, name: alone[place]}]++

		if plain[place].of == place && alone[place] != plain[place].name {
			meant[meaning{covers: props[place].Covers, name: plain[place].name}]++
		}
	}

	for _, place := range among {
		name, covers := alone[place], props[place].Covers
		if plain[place].of == place {
			name = plain[place].name
		}

		// Two functions may have been cut to one covers.
		if len(plain[place].module+"::"+name) > maxName && !strings.HasSuffix(covers, ellipsis) &&
			meant[meaning{covers: covers, name: name}] == 1 {
			own[props[place].Name] = name
		}
	}
}

// namesAlone gives the names that qualify would give the properties of one library without others.
func namesAlone(plain []naming, among []int) map[int]string {
	uses := map[string]int{}

	for _, place := range among {
		if plain[place].of == place {
			uses[plain[place].name]++
		}
	}

	names := make([]string, 0, len(among))

	for _, place := range among {
		if plain[place].of != place {
			break
		}

		name := plain[place].name
		if uses[name] > 1 {
			name = clip(plain[place].module+"::"+name, maxName)
		}

		names = append(names, name)
	}

	number(names)

	alone := make(map[int]string, len(among))
	for idx, name := range names {
		alone[among[idx]] = name
	}

	for _, place := range among[len(names):] {
		names = append(names, alone[plain[place].of])
	}

	number(names)

	for idx, place := range among {
		alone[place] = names[idx]
	}

	return alone
}

// repeated adds the properties at these places once more, or none of them where one is assumed or
// the claims would grow too large. A hub marks what a source leaves open only while the claims list
// all that it proves.
func repeated(props []Property, again []int) []Property {
	open := func(prop Property) bool { return prop.Status != statusProved }
	if len(again) == 0 || len(props)+len(again) > MaxProperties ||
		slices.ContainsFunc(props, open) {
		return props
	}

	all := slices.Clone(props)
	for _, at := range again {
		all = append(all, props[at])
	}

	numberAll(all)

	size := 1

	for idx := range all {
		one, err := json.Marshal(all[idx])
		size += len(one) + 1

		if err != nil || size > MaxBytes/2 {
			return props
		}
	}

	return all
}

func numberAll(props []Property) {
	names := make([]string, len(props))
	for idx := range props {
		names[idx] = props[idx].Name
	}

	number(names)

	for idx := range props {
		props[idx].Name = names[idx]
	}
}

// number gives .2, .3 and so on to the names that a module could not tell apart.
func number(names []string) {
	taken := make(map[string]bool, len(names))
	for _, name := range names {
		taken[name] = true
	}

	used := make(map[string]bool, len(names))
	last := map[string]int{}

	for idx, name := range names {
		if !used[name] {
			used[name] = true

			continue
		}

		for count := max(last[name], 1) + 1; ; count++ {
			suffix := "." + strconv.Itoa(count)

			next := clip(name, maxName-len(suffix)) + suffix
			if !taken[next] {
				taken[next], last[name], names[idx] = true, count, next

				break
			}
		}
	}
}

func markProperty(name, mark string, from origin) Property {
	says := "Never panics"
	if mark == markTotal {
		says += " and always ends"
	}

	return Property{
		Name:      clip(name+" "+mark, maxName),
		Status:    from.status,
		Says:      says,
		Scope:     from.scope,
		Covers:    clip(from.module, maxName),
		Statement: "#[" + mark + "]",
	}
}

// of tells what a function of a trait rests on, whether each implementation gives its body or not,
// and that nothing is proved of foreign code.
func (o origin) of(item *function) origin {
	switch {
	case item.within == wordTrait:
		o.scope = also("for every implementation of the trait", o.scope)
	case item.within == wordExtern && !item.body:
		o.status, o.scope = statusAssumed, also("assumed of foreign code", o.scope)
	default:
	}

	return o
}

// marked adds what a mark of the function takes as given.
func (o origin) marked(item *function, mark string) origin {
	trait, bounds, polls := "", "", ""

	if item.within == wordTrait && item.body {
		trait = givenTrait
	}

	if item.bounded {
		bounds = givenBounds
	}

	if item.async && mark == markTotal {
		polls = onlyPolls
	}

	o.scope = also(trait, bounds, polls, o.scope)

	return o
}

// on names the processor that an asm fn is proved for.
func (o origin) on(item *function) origin {
	if item.processor == "" {
		return o
	}

	name := "the processor that it names"
	if found := processor.FindStringSubmatch(item.processor); found != nil {
		name = found[1] + " processors"
	}

	o.scope = also("only on "+name, o.scope)

	return o
}

// contract gives what each ensures of a function rests on, and the ensures.
func contract(item *function) (string, []clause) {
	var (
		premises []string
		ensures  []clause
	)

	for _, one := range item.clauses {
		star := ""
		if one.star {
			star = "*"
		}

		switch {
		case one.kind == kindRequires:
			premises = append(premises, kindRequires+star+" { "+dedent(one.body)+" }\n")
		case one.kind == wordGhost:
			premises = append(premises, wordGhost+" "+one.name+": { "+dedent(one.body)+" }\n")
		case one.kind == kindEnsures && !one.star:
			ensures = append(ensures, one)
		default:
		}
	}

	before := strings.Join(premises, "")

	// clip reads no further, and every ensures repeats this.
	return before[:min(len(before), maxStatement+1)], ensures
}

func premise(one clause) bool { return one.kind == kindRequires || one.kind == wordGhost }

// premised adds to what a mark says the premises of its function, or that it has some.
func premised(says string, item *function) string {
	var parts []string

	for _, one := range item.clauses {
		if !premise(one) {
			continue
		}

		if len(one.body) > maxStatement {
			return says + unfit
		}

		_, plain := readAntt(one.body)
		text := strings.Join(strings.Fields(gap.ReplaceAllString(plain, " ")), " ")

		if one.kind == wordGhost {
			text = one.name + ": " + text
		}

		parts = append(parts, text)
	}

	if len(parts) == 0 {
		return says
	}

	full := says + ", when " + strings.Join(parts, " and ")
	if len(full) > maxSays {
		return says + unfit
	}

	return full
}

func functionProperties(item *function, from origin, into *collection) {
	from = from.on(item)
	covers := clip(from.module+"::"+item.name, maxName)

	before, ensures := contract(item)

	for _, mark := range item.marks {
		if !claimedMark(mark) {
			continue
		}

		prop := markProperty(item.name, mark, from.marked(item, mark).of(item))
		prop.Covers = covers
		prop.Says = premised(prop.Says, item)
		prop.state(strings.TrimSpace(prop.Statement + "\n" + before))
		into.add(&prop, from.module, item)
	}

	from = from.of(item)
	says := "Whenever " + item.name + " returns, this holds of its result"

	for idx, one := range ensures {
		if into.full() {
			return
		}

		name := item.name[:min(len(item.name), maxName+1)]

		if one.name != "" {
			name += "." + one.name
		} else if len(ensures) > 1 {
			name += "." + strconv.Itoa(idx+1)
		}

		prop := Property{
			Name:      clip(name, maxName),
			Status:    from.status,
			Says:      says,
			Scope:     from.scope,
			Covers:    covers,
			Statement: "",
		}
		prop.state(before + kindEnsures + " { " + dedent(one.body) + " }")
		into.add(&prop, from.module, item)
	}
}

// state gives a property its statement, and says so where that does not fit.
func (p *Property) state(text string) {
	if len(text) > maxStatement {
		p.Scope = also(cutShort, p.Scope)
	}

	p.Statement = clip(text, maxStatement)
}

func clip(text string, limit int) string {
	if len(text) <= limit {
		return text
	}

	cut := limit - len(ellipsis)
	for cut > 0 && text[cut]&0xC0 == 0x80 {
		cut--
	}

	return text[:cut] + ellipsis
}

func modulePath(crate, rel string) string {
	rel = strings.TrimSuffix(filepath.ToSlash(rel), filepath.Ext(rel))
	if rel == rootModule || rel == mainModule {
		return crate
	}

	rel = strings.TrimSuffix(strings.TrimSuffix(rel, "/mod"), "/"+rootModule)

	return crate + "::" + strings.ReplaceAll(rel, "/", "::")
}

func listFiles(root string, exts ...string) []string {
	return filesIn(os.DirFS(filepath.Dir(root)), filepath.Base(root), exts...)
}

// filesIn does not follow a link at root, as filepath.WalkDir does not.
func filesIn(fsys fs.FS, root string, exts ...string) []string {
	files := []string{}

	info, err := fs.Lstat(fsys, root)
	if err != nil || !info.IsDir() {
		return files
	}

	walkErr := fs.WalkDir(fsys, root, func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !slices.Contains(exts, path.Ext(file)) {
			return nil //nolint:nilerr // a missing folder has no files
		}

		if root != "." {
			file = strings.TrimPrefix(file, root+"/")
		}

		files = append(files, file)

		return nil
	})
	if walkErr != nil {
		return files
	}

	slices.Sort(files)

	return files
}

func dedent(body string) string {
	lines := strings.Split(strings.Trim(body, "\r\n"), "\n")
	indent := -1

	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}

		width := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent < 0 || width < indent {
			indent = width
		}
	}

	indent = max(indent, 0)

	for idx, line := range lines {
		if len(line) >= indent {
			line = line[indent:]
		}

		lines[idx] = strings.TrimRight(line, " \t\r")
	}

	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// grow stops once clip would cut, so that joining stays linear.
func grow(statement *string, line string) {
	if len(*statement) <= maxStatement {
		*statement += " " + line
	}
}

// lemmaReader keeps what the next line may go on with.
type lemmaReader struct {
	open       *string
	module     string
	props      []Property
	statements []string
	heading    moduleHead
}

// moduleHead is a module line that may stand over the file, or over a block below it.
type moduleHead struct {
	text   string
	indent int
	depth  int
	open   bool
	ended  bool
}

// lemmas reads what stands at the start of a line. A declaration goes on until the next such line,
// over blank lines and comments, and stands below the parameters of its module.
func lemmas(text string) []Property {
	read := lemmaReader{
		open: nil, module: "", props: []Property{}, statements: nil,
		heading: moduleHead{text: "", indent: 0, depth: 0, open: false, ended: false},
	}
	code, plain := readAntt(text)
	start := 0

	for line := range strings.Lines(code) {
		seen := strings.TrimRight(line, "\r\n")
		read.line(seen, plain[start:start+len(seen)])
		start += len(line)
	}

	// A module that has only levels says no more than a lemma that has them.
	before := ""
	if strings.ContainsAny(read.module, ":[") {
		before = strings.TrimSpace(read.module) + "\n"
		before = before[:min(len(before), maxStatement+1)]
	}

	for idx := range read.props {
		read.props[idx].state(before + read.statements[idx])
	}

	return read.props
}

// line takes the code of a line, and the same with its strings and with zeros for its comments.
func (l *lemmaReader) line(code, plain string) {
	if l.headed(code, plain) {
		return
	}

	switch loc := lemmaStart.FindStringSubmatchIndex(code); {
	case loc != nil:
		l.props = append(l.props, Property{
			Name:   clip(plain[loc[2]:loc[3]], maxName),
			Status: "", Says: "A lemma the build proved", Scope: "", Covers: "", Statement: "",
		})
		l.statements = append(l.statements, tidy(plain[loc[4]:]))
		l.open = &l.statements[len(l.statements)-1]
	case len(l.props) == 0 && moduleLine.MatchString(code):
		l.open = nil
		l.heading = moduleHead{text: "", indent: indentOf(code), depth: 0, open: true, ended: false}
		l.heading.read(code, plain)
	case tidy(plain) == "":
	case !continues(plain):
		l.open = nil
	case l.open != nil:
		grow(l.open, tidy(plain))
	default:
	}
}

// headed goes on with a module line. Text further in below its where is a block of its own, and
// without one the module is the whole file.
func (l *lemmaReader) headed(code, plain string) bool {
	head := &l.heading
	if !head.open || tidy(plain) == "" {
		return false
	}

	deeper := indentOf(code) > head.indent

	if !head.ended && (deeper || head.depth > 0 || continues(plain)) {
		head.read(code, plain)

		return true
	}

	head.open = false

	if head.ended && deeper {
		return true
	}

	grow(&l.module, head.text)

	return false
}

func (h *moduleHead) read(code, plain string) {
	grow(&h.text, tidy(plain))

	for _, loc := range anttPart.FindAllStringIndex(code, -1) {
		switch word := code[loc[0]:loc[1]]; word {
		case "(", "{", "⦃":
			h.depth++
		case ")", "}", "⦄":
			h.depth--
		default:
			h.ended = h.ended || h.depth <= 0 && word == "where"
		}
	}
}

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// tidy gives a line without its comments.
func tidy(line string) string {
	return strings.TrimSpace(gap.ReplaceAllString(line, " "))
}

// continues tells a line that goes on with a declaration: it stands to the right, or starts with
// what closes a bracket.
func continues(line string) bool {
	return strings.ContainsAny(line[:1], " \t\x00)]}") || strings.HasPrefix(line, "⦄") ||
		strings.HasPrefix(line, "!}")
}
