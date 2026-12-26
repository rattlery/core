package defs

import (
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/internal/hook"
)

// MaxContractBytes is the size beyond which Resolve reads no contract.
const MaxContractBytes = 64 << 10

const (
	maxHops    = 8
	maxImports = 2000
	maxParts   = 16
	// maxSteps ends one search through re-exports, which then leaves the name out.
	maxSteps = 256
	// stepCost is what one step of a search costs of a Set's budget beyond its bytes.
	stepCost = 64
)

var (
	namePattern = regexp.MustCompile(
		`[\p{L}_][\p{L}\p{M}\p{N}_'?!-]*(?:\.[\p{L}\p{M}\p{N}_'?!-]+)*`,
	)
	lambdaNames = regexp.MustCompile(`λ([^.↦]*)[.↦]`)
	letNames    = regexp.MustCompile(`\blet\s+([^=:]*)[=:]`)
	typedNames  = regexp.MustCompile(`[({⦃]([^(){}⦃⦄:=]*):`)
	armNames    = regexp.MustCompile(`[|\[]([^|\[\]↦]*)↦`)
	forNames    = regexp.MustCompile(`[∀∃Σ]([^,.:]*)[,.:]`)
	ghostBlock  = regexp.MustCompile(
		`\bghost\s*\{(\s*(?:pub\s+)?(?:from|use|open)\b(?:[^{}]|\{[^{}]*\})*)\}`,
	)
	universes = regexp.MustCompile(`\{[^{}]*\}`)
	rustFn    = regexp.MustCompile(`\bfn\s+\w+`)
	rustTyped = regexp.MustCompile(`\b([a-z_]\w*)\s*:(?:[^:]|$)`)
	letWord   = regexp.MustCompile(`\blet\b`)
	typeNote  = regexp.MustCompile(`:[^)\]}⦄]*`)
	rustPath  = regexp.MustCompile(
		`[\p{L}\p{N}_>]*(?:\s*::\s*(?:<[^<>]*>|[\p{L}\p{N}_]+))+`,
	)
	importStart = regexp.MustCompile(`(?m)(?:^|;)\s*(?:pub\s+)?(?:from|use|open)\s`)
)

type target struct{ module, name string }

type imports struct {
	// alias is empty for a name that stands for two modules.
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
	spaced := universes.ReplaceAllString(statement, " ")
	for _, mark := range []string{"(", ")", ";"} {
		spaced = strings.ReplaceAll(spaced, mark, " ")
	}

	words := strings.Fields(strings.ReplaceAll(spaced, ",", " , "))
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
		i.bind(words[3], words[1])
		share(words[3], target{module: words[1], name: ""})
	case words[0] == wordFrom && len(words) > 3 && words[2] == wordUse:
		for part := range strings.SplitSeq(strings.Join(words[3:], " "), ",") {
			i.from(words[1], strings.Fields(part), share)
		}
	default:
	}
}

func (i *imports) bind(alias, module string) {
	if old, taken := i.alias[alias]; taken && old != module {
		module = ""
	}

	i.alias[alias] = module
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

// absolute reads a module that is not in a library as one below base, and "crate" as the library
// of base.
func absolute(module, base string) string {
	if rest, ok := strings.CutPrefix(module, "crate."); ok {
		if after, rooted := strings.CutPrefix(base, root+"."); rooted {
			library, _, _ := strings.Cut(after, ".")

			return root + "." + library + ".crate." + rest
		}
	}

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

// ghostImports gives the imports that a Rust source file makes for its contracts.
func ghostImports(code string) []string {
	var out []string

	for _, block := range ghostBlock.FindAllStringSubmatch(code, -1) {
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

// rustParams gives the parameter names of the functions in a Rust source file.
func rustParams(code string) map[string]bool {
	out := map[string]bool{}

	for loc := rustFn.FindStringIndex(code); loc != nil; loc = rustFn.FindStringIndex(code) {
		code = code[loc[1]:]
		start, end := parameters(code)
		list := code[start:end]

		for _, found := range rustTyped.FindAllStringSubmatch(list, -1) {
			out[found[1]] = true
		}

		code = code[end:]
	}

	return out
}

// parameters finds what stands in the first round brackets outside angle brackets.
func parameters(code string) (start, end int) { //nolint:nonamedreturns // tells the two apart
	start = opening(code)
	depth := 1

	for pos := start; pos < len(code); pos++ {
		depth += bracket(rune(code[pos]))
		if depth == 0 {
			return start, pos
		}
	}

	return start, len(code)
}

// opening gives the offset behind the bracket that opens a parameter list, or where there is none.
func opening(code string) int {
	angle := 0

	for pos := range len(code) {
		switch code[pos] {
		case '<':
			angle++
		case '>':
			if pos == 0 || code[pos-1] != '-' {
				angle--
			}
		case '(':
			if angle <= 0 {
				return pos + 1
			}
		default:
		}
	}

	return len(code)
}

// Ref is a name in a contract and the definition it points to.
type Ref struct {
	Text string
	Def  Def
}

// Resolve gives, for each contract of the Rust file source, the names that surely point to a
// definition of the package. The file is the source's path. It gives nothing where the Set is
// incomplete or the source is over MaxFileBytes, and nothing for a contract over MaxContractBytes.
func (s *Set) Resolve(file, source string, contracts ...string) [][]Ref {
	out := make([][]Ref, len(contracts))
	if s.incomplete || len(source) > MaxFileBytes || !s.spend(shapeCost*len(source)) {
		return out
	}

	code := hook.RustCode(source)
	seen := newImports()

	for _, statement := range ghostImports(code) {
		seen.add(statement, "")
	}

	if seen.count >= maxImports {
		return out
	}

	if _, taken := seen.alias[specsDir]; !taken {
		if dir, ok := s.home(file); ok && len(s.libs[dir]) == 1 {
			seen.alias[specsDir] = root + "." + s.libs[dir][0] + "." + specsDir
		}
	}

	params := rustParams(code)
	for at, contract := range contracts {
		out[at] = s.links(&seen, params, contract)
	}

	return out
}

func (s *Set) links(seen *imports, params map[string]bool, contract string) []Ref {
	if len(contract) > MaxContractBytes || !s.spend(shapeCost*len(contract)) {
		return nil
	}

	var out []Ref

	code, _ := hook.ReadAntt(hook.RustCode(contract))
	for _, name := range names(rustPath.ReplaceAllString(code, " ")) {
		head, _, _ := strings.Cut(name, ".")
		if params[head] {
			continue
		}

		got := s.lookup(seen, nil, nil, name)
		if got.unsure || len(got.out) != 1 {
			continue
		}

		for at := range got.out {
			if at >= 0 {
				out = append(out, Ref{Text: name, Def: s.all[at].def})
			}
		}
	}

	// A search that ran out of budget may have missed a second definition.
	if s.left < 0 {
		return nil
	}

	return out
}

// names gives each name of the code once, without those that the code or the caller binds.
func names(code string, taken ...string) []string {
	bound := map[string]bool{}
	for _, name := range taken {
		bound[name] = true
	}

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

// hits collects what a name may stand for. Only a single definition counts for a link.
type hits struct {
	set *Set
	// seen are the places the search went to.
	seen  map[target]bool
	out   map[int]bool
	steps int
	// unsure is set where the search is cut short or meets a name for two modules.
	unsure bool
}

func (s *Set) lookup(seen *imports, own *module, scope []string, name string) hits {
	parts := strings.Split(name, ".")
	got := hits{set: s, seen: map[target]bool{}, out: map[int]bool{}, steps: 0, unsure: false}

	if len(parts) > maxParts || !s.spend(stepCost+len(name)) {
		got.unsure = true

		return got
	}

	if own != nil {
		for depth := len(scope); depth >= 0 && len(got.out) == 0; depth-- {
			local := strings.Join(append(slices.Clone(scope[:depth]), name), ".")
			if !s.spend(stepCost + len(local)) {
				got.unsure = true

				return got
			}

			got.declared(own, local)
		}
	}

	if len(got.out) == 0 {
		got.imported(seen, parts)
	}

	return got
}

// declared takes a definition, or else the type that has a constructor or field of this name.
func (h *hits) declared(mod *module, name string) {
	if at, ok := mod.names[name]; ok {
		h.out[at] = true

		return
	}

	owner, member, dotted := strings.CutLast(name, ".")
	if at, ok := mod.names[owner]; dotted && ok && at >= 0 && h.set.all[at].members[member] {
		h.out[at] = true
	}
}

// explicit tells a name that an import gives by itself, so that no "open" may supply it.
func (i *imports) explicit(head string) bool {
	_, alias := i.alias[head]

	return alias || len(i.bare[head]) > 0
}

func (h *hits) imported(seen *imports, parts []string) {
	for _, one := range seen.bare[parts[0]] {
		h.walk(one.module, append([]string{one.name}, parts[1:]...), 0)
	}

	if module, ok := seen.alias[parts[0]]; ok && len(parts) > 1 {
		h.unsure = h.unsure || module == ""
		h.walk(module, parts[1:], 0)
	}

	if !seen.explicit(parts[0]) {
		h.opened(seen, parts)
	}

	if parts[0] != root {
		return
	}

	for cut := len(parts) - 1; cut > 1; cut-- {
		h.walk(strings.Join(parts[:cut], "."), parts[cut:], 0)
	}
}

func (h *hits) opened(seen *imports, parts []string) {
	for _, module := range seen.open {
		if h.unsure {
			return
		}

		if full, ok := seen.alias[module]; ok {
			module = full
		}

		h.walk(module, parts, 0)
	}
}

// walk looks a name up in a module, its files below and what it gives on with "pub".
func (h *hits) walk(name string, parts []string, hop int) {
	if h.unsure {
		return
	}

	h.steps++
	key := target{module: name, name: strings.Join(parts, ".")}
	h.unsure = !h.set.spend(stepCost+len(name)+len(key.name)) || h.steps > maxSteps

	if h.unsure || h.seen[key] {
		return
	}

	if hop > maxHops {
		h.unsure = true

		return
	}

	h.seen[key] = true

	mod, listed := h.set.modules[name]
	if mod != nil {
		h.declared(mod, key.name)
		h.passedOn(mod, parts, hop)
	}

	// Two files under one name are listed without a module.
	h.unsure = h.unsure || listed && mod == nil

	if len(parts) > 1 {
		h.walk(name+"."+parts[0], parts[1:], hop+1)
	}
}

// passedOn follows what a module gives on with "pub".
func (h *hits) passedOn(mod *module, parts []string, hop int) {
	given := mod.imports.pubs[parts[0]]
	if alias, ok := mod.imports.alias[parts[0]]; ok && alias == "" && len(given) > 0 {
		h.unsure = true
	}

	if len(given) == 0 {
		for _, one := range mod.imports.pubs[glob] {
			if h.unsure {
				return
			}

			h.walk(one.module, parts, hop+1)
		}
	}

	for _, one := range given {
		rest := parts[1:]
		if one.name != "" {
			rest = append([]string{one.name}, rest...)
		}

		if len(rest) > 0 {
			h.walk(one.module, rest, hop+1)
		}
	}
}
