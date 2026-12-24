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
	// home is the heading of every block around it, which tells the methods of two types apart.
	home string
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
	found := sourced(dir, &target{
		library:  crate,
		tests:    nil,
		unproved: unproved,
		open:     unproved,
		axioms:   assumed,
		proved:   true,
	})

	return qualify(found.props, found.places)
}

func sourced(dir string, pkg *target) *collection {
	into := &collection{
		seen: newDistinct(), sites: map[site]bool{}, said: "",
		props: nil, places: nil, kept: 0, warnings: nil,
	}
	fromCode(dir, pkg, into)
	fromLemmas(dir, pkg.library, into)

	if len(pkg.axioms) > 0 {
		into.assuming("assumes " + strings.Join(pkg.axioms, ", "))
	}

	return into
}

// place says where a property was read, and whether its name has to wait for the others.
type place struct {
	module string
	// repeat is another block's property that is the same in every field.
	repeat bool
	// late is of a library that only its list of proofs lets in.
	late bool
}

type site struct {
	home string
	key  identity
}

// collection holds distinct properties, one past the cap at most, so that encoding refuses them.
type collection struct {
	seen  distinct
	sites map[site]bool
	// said is the last Says that was made valid, which all ensures of a function share.
	said   string
	props  []Property
	places []place
	// warnings say where a source could not be read to its end.
	warnings []string
	// kept counts the properties that are no repeat.
	kept int
}

func (c *collection) full() bool {
	return c.kept > MaxProperties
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

func (c *collection) add(prop *Property, module, home string) {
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

	here := site{key: key, home: home}
	_, repeat := c.seen.met[key]

	if c.sites[here] || repeat && len(c.props)-c.kept > MaxProperties {
		return
	}

	c.sites[here], c.seen.met[key] = true, false
	if !repeat {
		c.kept++
	}

	c.props = append(c.props, *prop)
	c.places = append(c.places, place{module: module, repeat: repeat, late: false})
}

func fromCode(dir string, pkg *target, into *collection) {
	sources, unread := reachable(dir)
	open := leftOut(sources, pkg.unproved)

	var left spared

	left.unread = unread || callsUnread(sources)

	for _, one := range sources {
		left.add(&one.spared)
	}

	for _, rel := range listFiles(filepath.Join(dir, "src"), ".rt", ".rs") {
		one, compiles := sources[rel]
		if !compiles {
			continue
		}

		if one.why != "" {
			into.warnings = append(into.warnings, fmt.Sprintf(
				"%.100q line %d: %s", "src/"+rel, one.line, one.why,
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

		for _, item := range one.functions {
			functionProperties(item, from, into)
		}
	}
}

// crateMarks claims the marks of the crate, which only its root can carry.
func crateMarks(marks []string, from origin, left *spared, into *collection) {
	for _, mark := range marks {
		if claimedMark(mark) {
			from.scope = also(left.except(mark), left.under(mark), left.given(mark))
			prop := markProperty("crate", mark, from)
			into.add(&prop, from.module, "")
		}
	}
}

func claimedMark(mark string) bool { return mark == markTotal || mark == markPanics }

func fromLemmas(dir, crate string, into *collection) {
	for _, rel := range listFiles(filepath.Join(dir, "lemmas"), ".antt") {
		raw, err := os.ReadFile( //nolint:gosec // the package folder
			filepath.Join(dir, "lemmas", filepath.FromSlash(rel)),
		)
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
			into.add(&lemma, module, "")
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

type modules struct {
	below map[string][]string
	files map[string]bool
}

// Rattle names a module by its path with "-" between the parts.
func leftOut(sources map[string]*source, unproved []string) map[string]bool {
	tree := moduleTree(sources)
	whole, inline := map[string]bool{}, map[string]bool{}

	for _, name := range unproved {
		module := strings.ReplaceAll(name, "-", "::")
		whole[module] = true

		if tree.files[module] {
			continue
		}

		for !tree.files[module] {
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
	met         map[identity]bool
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
		met:   map[identity]bool{},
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

// qualify drops repeated properties and tells apart the names that two of them share. What is late
// or a repeat comes last, so that it moves no name of the others.
func qualify(props []Property, places []place) []Property {
	names := naming{seen: newDistinct(), at: map[identity]int{}, taken: map[string]bool{}, out: nil}
	names.first(props, places, false)
	number(names.out)

	before := len(names.out)

	// A hub marks what a source leaves open only while the claims list all that it proves, so
	// nothing joins a list that leaves something open.
	open := func(prop Property) bool { return prop.Status != statusProved }
	if slices.ContainsFunc(names.out, open) {
		return names.out
	}

	for _, prop := range names.out {
		names.taken[prop.Name] = true
	}

	names.first(props, places, true)

	for idx, prop := range props {
		if places[idx].repeat {
			prop.Name = names.out[names.at[names.seen.key(&prop)]].Name
			names.out = append(names.out, prop)
		}
	}

	if len(names.out) == before || !roomFor(names.out) {
		return names.out[:before]
	}

	number(names.out)

	return names.out
}

type naming struct {
	seen  distinct
	at    map[identity]int
	taken map[string]bool
	out   []Property
}

// first adds each property that is neither a repeat nor added yet, of the late ones or the others.
func (n *naming) first(props []Property, places []place, late bool) {
	wanted := func(idx int) bool { return !places[idx].repeat && places[idx].late == late }
	uses := make(map[string]int, len(props))
	counted := map[identity]bool{}

	for idx, prop := range props {
		if key := n.seen.key(&prop); wanted(idx) && !counted[key] {
			counted[key] = true
			uses[prop.Name]++
		}
	}

	for idx, prop := range props {
		key := n.seen.key(&prop)
		if _, added := n.at[key]; added || !wanted(idx) {
			continue
		}

		if uses[prop.Name] > 1 || n.taken[prop.Name] {
			prop.Name = clip(places[idx].module+"::"+prop.Name, maxName)
		}

		n.at[key] = len(n.out)
		n.out = append(n.out, prop)
	}
}

// roomFor keeps what is added from making claims too large to publish.
func roomFor(props []Property) bool {
	if len(props) > MaxProperties {
		return false
	}

	whole, err := json.Marshal(props)

	return err == nil && len(whole) <= MaxBytes/2
}

// number gives .2, .3 and so on to the names that a module could not tell apart.
func number(props []Property) {
	taken := make(map[string]bool, len(props))
	for _, prop := range props {
		taken[prop.Name] = true
	}

	used := make(map[string]bool, len(props))
	last := map[string]int{}

	for idx := range props {
		name := props[idx].Name
		if !used[name] {
			used[name] = true

			continue
		}

		for count := max(last[name], 1) + 1; ; count++ {
			suffix := "." + strconv.Itoa(count)

			next := clip(name, maxName-len(suffix)) + suffix
			if !taken[next] {
				taken[next], last[name], props[idx].Name = true, count, next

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
		into.add(&prop, from.module, item.home)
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
		into.add(&prop, from.module, item.home)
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
	files := []string{}

	walkErr := filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !slices.Contains(exts, filepath.Ext(file)) {
			return nil //nolint:nilerr // a missing folder has no files
		}

		rel, relErr := filepath.Rel(root, file)
		if relErr == nil {
			files = append(files, filepath.ToSlash(rel))
		}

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
