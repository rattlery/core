package claims

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	maxName      = 200
	maxStatement = 2000
	rootModule   = "lib"
	mainModule   = "main"
	kindRequires = "requires"
	kindEnsures  = "ensures"
	ellipsis     = "..."
)

var (
	funcName   = regexp.MustCompile(`\bfn\s+([A-Za-z_][A-Za-z0-9_]*)`)
	crateMark  = regexp.MustCompile(`#!\[(total|never_panics)\]`)
	fnMark     = regexp.MustCompile(`#\[(total|never_panics)\]`)
	lemmaStart = regexp.MustCompile(`^pub\s+(?:abbrev\s+)?([^\s:{]+)\s*(?:\{[^}]*\}\s*)?:\s*(.*)$`)
	clauseHead = regexp.MustCompile(
		`\b(requires|ensures|total_if|panics_only_if|canceled|always|spec|ghost)\b((?:\s+\w+)*)\s*:?\s*$`,
	)
)

type clause struct {
	kind string
	name string
	body string
}

type function struct {
	name    string
	marks   []string
	clauses []clause
}

type origin struct {
	module string
	status string
	marks  string
	scope  string
}

func SourceProperties(dir, crate string, assumed, unproved []string) []Property {
	return qualify(sourced(dir, &target{
		library:  crate,
		tests:    nil,
		unproved: unproved,
		open:     unproved,
		axioms:   assumed,
		proved:   true,
	}))
}

func sourced(dir string, pkg *target) ([]Property, moduleNames) {
	scope := ""

	if len(pkg.axioms) > 0 {
		scope = "assumes " + strings.Join(pkg.axioms, ", ")
	}

	into := &collection{seen: map[Property]bool{}, props: nil, modules: nil}
	fromCode(dir, scope, pkg, into)
	fromLemmas(dir, scope, pkg.library, into)

	return into.props, into.modules
}

// collection holds distinct properties, one past the cap at most, so that encoding refuses them.
type collection struct {
	seen    map[Property]bool
	props   []Property
	modules moduleNames
}

func (c *collection) full() bool {
	return len(c.props) > MaxProperties
}

func (c *collection) add(prop *Property, module string) {
	if c.full() || c.seen[*prop] {
		return
	}

	c.seen[*prop] = true
	c.props, c.modules = append(c.props, *prop), append(c.modules, module)
}

func fromCode(dir, scope string, pkg *target, into *collection) {
	sources := reachable(dir)
	open := leftOut(sources, pkg.unproved)

	for _, rel := range listFiles(filepath.Join(dir, "src"), ".rt", ".rs") {
		text, compiles := sources[rel]
		if !compiles || into.full() {
			continue
		}

		raw, err := os.ReadFile( //nolint:gosec // the package folder
			filepath.Join(dir, "src", filepath.FromSlash(rel)),
		)
		if err != nil {
			continue
		}

		from := origin{
			module: modulePath(
				pkg.library,
				rel,
			),
			status: statusProved,
			marks:  statusProved,
			scope:  scope,
		}
		if len(pkg.open) > 0 || open[rel] {
			from.marks = statusAssumed
		}

		if open[rel] {
			from.status = statusAssumed
		}

		fileProperties(text, string(raw), from, into)
	}
}

func fromLemmas(dir, scope, crate string, into *collection) {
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
			lemma.Scope = scope
			into.add(&lemma, module)
		}
	}
}

func moduleTree(sources map[string]string) modules {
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
func leftOut(sources map[string]string, unproved []string) map[string]bool {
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

// qualify drops repeated properties and tells apart the names that two of them share.
func qualify(props []Property, modules []string) []Property {
	seen := make(map[Property]bool, len(props))
	uses := make(map[string]int, len(props))

	for _, prop := range props {
		if !seen[prop] {
			seen[prop] = true
			uses[prop.Name]++
		}
	}

	out := make([]Property, 0, len(seen))

	for idx, prop := range props {
		if !seen[prop] {
			continue
		}

		seen[prop] = false

		if uses[prop.Name] > 1 {
			prop.Name = clip(modules[idx]+"::"+prop.Name, maxName)
		}

		out = append(out, prop)
	}

	number(out)

	return out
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

func fileProperties(text, raw string, from origin, into *collection) {
	whole := from
	whole.status = from.marks

	for _, mark := range crateMark.FindAllStringSubmatch(text, -1) {
		prop := markProperty("crate", mark[1], whole)
		into.add(&prop, from.module)
	}

	for _, found := range functions(text, raw) {
		functionProperties(found, from, into)
	}
}

func markProperty(name, mark string, from origin) Property {
	says := "Never panics"
	if mark == "total" {
		says = "Never panics and always ends"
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

func functionProperties(item function, from origin, into *collection) {
	covers := clip(from.module+"::"+item.name, maxName)

	for _, mark := range item.marks {
		prop := markProperty(item.name, mark, from)
		prop.Covers = covers
		into.add(&prop, from.module)
	}

	var requires []string

	var ensures []clause

	for _, one := range item.clauses {
		if one.kind == kindRequires {
			requires = append(requires, kindRequires+" { "+one.body+" }")
		} else {
			ensures = append(ensures, one)
		}
	}

	before := strings.Join(append(requires, ""), "\n")
	// clip reads no further, and every ensures repeats this.
	before = before[:min(len(before), maxStatement+1)]
	says := "Whenever " + item.name + " returns, this holds of its result"

	for idx, one := range ensures {
		if into.full() {
			return
		}

		name := item.name

		if one.name != "" {
			name += "." + one.name
		} else if len(ensures) > 1 {
			name += "." + strconv.Itoa(idx+1)
		}

		into.add(&Property{
			Name:      clip(name, maxName),
			Status:    from.status,
			Says:      says,
			Scope:     from.scope,
			Covers:    covers,
			Statement: clip(before+kindEnsures+" { "+one.body+" }", maxStatement),
		}, from.module)
	}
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

	walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !slices.Contains(exts, filepath.Ext(path)) {
			return nil //nolint:nilerr // a missing folder has no files
		}

		rel, relErr := filepath.Rel(root, path)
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

func functions(text, raw string) []function {
	found := []function{}

	for _, loc := range funcName.FindAllStringSubmatchIndex(text, -1) {
		item := function{
			name:    text[loc[2]:loc[3]],
			marks:   marksBefore(text[:loc[0]]),
			clauses: scanClauses(text, raw, loc[1]),
		}

		if len(item.marks) > 0 || len(item.clauses) > 0 {
			found = append(found, item)
		}
	}

	return found
}

func marksBefore(head string) []string {
	if cut := strings.LastIndexAny(head, "};"); cut >= 0 {
		head = head[cut+1:]
	}

	found := fnMark.FindAllStringSubmatch(head, -1)
	marks := make([]string, 0, len(found))

	for _, mark := range found {
		marks = append(marks, mark[1])
	}

	return marks
}

func scanClauses(text, raw string, from int) []clause {
	clauses := []clause{}

	for pos := from; pos < len(text); {
		next := strings.IndexAny(text[pos:], "{;")
		if next < 0 || text[pos+next] == ';' {
			return clauses
		}

		head := clauseHead.FindStringSubmatch(text[pos : pos+next])
		if head == nil {
			return clauses
		}

		end := closingBrace(text, pos+next+1)
		if end < 0 {
			return clauses
		}

		if head[1] == kindRequires || head[1] == kindEnsures {
			clauses = append(clauses, clause{
				kind: head[1],
				name: strings.Join(strings.Fields(head[2]), " "),
				body: dedent(raw[pos+next+1 : end]),
			})
		}

		pos = end + 1
	}

	return clauses
}

func closingBrace(text string, start int) int {
	depth := 1

	for idx := start; idx < len(text); idx++ {
		switch text[idx] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return idx
			}
		default:
		}
	}

	return -1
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
func grow(statement, line string) string {
	if len(statement) > maxStatement {
		return statement
	}

	return statement + " " + strings.TrimSpace(line)
}

func lemmas(text string) []Property {
	props := []Property{}

	open := false

	seen := slices.Collect(strings.Lines(mask(text, "{-", "-}", "--", false)))

	for idx, line := range slices.Collect(strings.Lines(text)) {
		line = strings.TrimRight(line, "\r\n")

		var match []string
		if lemmaStart.MatchString(strings.TrimRight(seen[idx], "\r\n")) {
			match = lemmaStart.FindStringSubmatch(line)
		}

		switch {
		case match != nil:
			props = append(props, Property{
				Name:      clip(match[1], maxName),
				Status:    "",
				Says:      "A lemma the build proved",
				Scope:     "",
				Covers:    "",
				Statement: strings.TrimSpace(match[2]),
			})
			open = true
		case open && strings.TrimSpace(line) != "" && (line[0] == ' ' || line[0] == '\t'):
			last := &props[len(props)-1]
			last.Statement = grow(last.Statement, line)
		default:
			open = false
		}
	}

	for idx := range props {
		props[idx].Statement = clip(props[idx].Statement, maxStatement)
	}

	return props
}
