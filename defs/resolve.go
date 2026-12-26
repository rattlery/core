package defs

import (
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/claims"
)

const (
	maxHops    = 8
	maxImports = 2000
	maxParts   = 16
)

var (
	namePattern = regexp.MustCompile(
		`[\p{L}_][\p{L}\p{M}\p{N}_'?!-]*(?:\.[\p{L}\p{M}\p{N}_'?!-]+)*`,
	)
	lambdaNames = regexp.MustCompile(`λ([^.↦]*)[.↦]`)
	letNames    = regexp.MustCompile(`\blet\s+([^=:]*)[=:]`)
	typedNames  = regexp.MustCompile(`[({⦃]([^(){}⦃⦄:=]*):`)
	armNames    = regexp.MustCompile(`[|\[]([^|\[\]↦]*)↦`)
	forNames    = regexp.MustCompile(`[∀∃Σ]([^,.]*)[,.]`)
	ghostBlock  = regexp.MustCompile(`\bghost\s*\{(\s*(?:pub\s+)?(?:from|use|open)\b[^{}]*)\}`)
	rustComment = regexp.MustCompile(`//[^\n]*`)
	importStart = regexp.MustCompile(`(?m)(?:^|;)\s*(?:pub\s+)?(?:from|use|open)\s`)
)

type target struct{ module, name string }

type imports struct {
	alias map[string]string
	bare  map[string][]target
	pubs  map[string][]target
	open  []string
	count int
}

func newImports() imports {
	return imports{
		alias: map[string]string{}, bare: map[string][]target{}, open: nil,
		pubs: map[string][]target{}, count: 0,
	}
}

// add reads one "use", "from … use" or "open" statement of the module named base.
func (i *imports) add(statement, base string) {
	marks := strings.NewReplacer("(", " ", ")", " ", ",", " , ", ";", " ")
	words := strings.Fields(marks.Replace(statement))
	share := func(string, target) {}

	for len(words) > 0 && (words[0] == wordPub || words[0] == wordUnfoldable) {
		if words[0] == wordPub {
			share = i.expose
		}

		words = words[1:]
	}

	if len(words) < 2 || i.count >= maxImports {
		return
	}

	i.count++

	if words[0] == wordOpen {
		i.open = append(i.open, words[1])

		return
	}

	words[1] = absolute(words[1], base)
	i.take(words, share)
}

// take reads the words of a "use" or a "from … use".
func (i *imports) take(words []string, share func(string, target)) {
	switch {
	case words[0] == wordUse && len(words) >= 4 && words[2] == "as":
		i.alias[words[3]] = words[1]
		share(words[3], target{module: words[1], name: ""})
	case words[0] == wordFrom && len(words) > 3 && words[2] == wordUse:
		for part := range strings.SplitSeq(strings.Join(words[3:], " "), ",") {
			i.from(words[1], strings.Fields(part), share)
		}
	default:
	}
}

// from reads one entry of a "from … use" list, which may rename with "as".
func (i *imports) from(module string, entry []string, share func(string, target)) {
	if len(entry) == 0 || i.count >= maxImports {
		return
	}

	i.count++
	alias, what := entry[0], target{module: module, name: entry[0]}

	if len(entry) == 3 && entry[1] == "as" {
		alias = entry[2]
	}

	if entry[0] == glob {
		i.open = append(i.open, module)
		what.name = ""
	} else {
		i.bare[alias] = append(i.bare[alias], what)
	}

	share(alias, what)
}

// absolute reads a module that is not in a library as one below base.
func absolute(module, base string) string {
	head, _, _ := strings.Cut(module, ".")
	if base == "" || strings.HasPrefix(head, root) || head == "std" || head == "native" ||
		head == "Prim" {
		return module
	}

	return base + "." + module
}

func (i *imports) expose(alias string, what target) {
	i.pubs[alias] = append(i.pubs[alias], what)
}

// Imports gives the imports that a Rust source file makes for its contracts.
func Imports(source string) []string {
	var out []string

	for _, block := range ghostBlock.FindAllStringSubmatch(rustComment.ReplaceAllString(source, ""), -1) {
		starts := importStart.FindAllStringIndex(block[1], -1)

		for index, loc := range starts {
			end := len(block[1])
			if index+1 < len(starts) {
				end = starts[index+1][0]
			}

			out = append(out, strings.Trim(block[1][loc[0]:end], "; \t\r\n"))
		}
	}

	return out
}

// Ref is a name in a contract and the definition it points to.
type Ref struct {
	Text string
	Def  Def
}

// Resolve gives the names in a contract of file that surely point to a definition of the package.
func (s *Set) Resolve(file, contract string, statements []string) []Ref {
	seen := newImports()
	for _, statement := range statements {
		seen.add(statement, "")
	}

	if _, taken := seen.alias[specsDir]; !taken {
		if dir, ok := s.home(file); ok && len(s.libs[dir]) == 1 {
			seen.alias[specsDir] = root + "." + s.libs[dir][0] + "." + specsDir
		}
	}

	var out []Ref

	code, _ := claims.ReadAntt(rustComment.ReplaceAllString(contract, ""))
	for _, name := range names(code) {
		if index, ok := s.lookup(&seen, nil, nil, name); ok {
			out = append(out, Ref{Text: name, Def: s.all[index].def})
		}
	}

	return out
}

// names gives each name of the code once, without those that the code itself binds.
func names(code string) []string {
	bound := map[string]bool{}

	for _, pattern := range []*regexp.Regexp{lambdaNames, letNames, typedNames, armNames, forNames} {
		for _, match := range pattern.FindAllStringSubmatch(code, -1) {
			for _, name := range namePattern.FindAllString(match[1], -1) {
				bound[name] = true
			}
		}
	}

	var out []string

	for _, loc := range namePattern.FindAllStringIndex(code, -1) {
		name := code[loc[0]:loc[1]]
		head, _, _ := strings.Cut(name, ".")
		field := loc[0] > 0 && code[loc[0]-1] == '.'

		if !field && !bound[head] {
			bound[name] = bound[name] || name == head
			out = append(out, name)
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// hits collects what a name may stand for. Only a single definition counts.
type hits struct {
	set  *Set
	seen map[target]bool
	out  map[int]bool
}

func (s *Set) lookup(seen *imports, own *module, scope []string, name string) (int, bool) {
	parts := strings.Split(name, ".")
	if len(parts) > maxParts {
		return 0, false
	}

	got := hits{set: s, seen: map[target]bool{}, out: map[int]bool{}}

	if own != nil {
		for depth := len(scope); depth >= 0 && len(got.out) == 0; depth-- {
			got.declared(own, strings.Join(append(slices.Clone(scope[:depth]), name), "."))
		}
	}

	if len(got.out) == 0 {
		got.imported(seen, parts)
	}

	if len(got.out) != 1 {
		return 0, false
	}

	for at := range got.out {
		return at, at >= 0
	}

	return 0, false
}

func (h *hits) declared(mod *module, name string) {
	if at, ok := mod.names[name]; ok {
		h.out[at] = true
	}
}

func (h *hits) imported(seen *imports, parts []string) {
	for _, one := range seen.bare[parts[0]] {
		h.walk(one.module, append([]string{one.name}, parts[1:]...), 0)
	}

	if module, ok := seen.alias[parts[0]]; ok && len(parts) > 1 {
		h.walk(module, parts[1:], 0)
	}

	for _, module := range seen.open {
		if full, ok := seen.alias[module]; ok {
			module = full
		}

		h.walk(module, parts, 0)
	}

	if parts[0] != root {
		return
	}

	for cut := len(parts) - 1; cut > 1; cut-- {
		h.walk(strings.Join(parts[:cut], "."), parts[cut:], 0)
	}
}

// walk looks a name up in a module, its files below and what it gives on with "pub".
func (h *hits) walk(name string, parts []string, hop int) {
	key := target{module: name, name: strings.Join(parts, ".")}
	if hop > maxHops || h.seen[key] {
		return
	}

	h.seen[key] = true
	mod := h.set.modules[name]

	if mod != nil {
		h.declared(mod, key.name)

		for _, one := range mod.imports.pubs[glob] {
			h.walk(one.module, parts, hop+1)
		}

		for _, one := range mod.imports.pubs[parts[0]] {
			rest := parts[1:]
			if one.name != "" {
				rest = append([]string{one.name}, rest...)
			}

			if len(rest) > 0 {
				h.walk(one.module, rest, hop+1)
			}
		}
	}

	if len(parts) > 1 {
		h.walk(name+"."+parts[0], parts[1:], hop+1)
	}
}
