package defs

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rattlery/core/internal/hook"
)

// MaxContractBytes is the size beyond which Resolve reads no contract.
const MaxContractBytes = 64 << 10

const (
	maxParts = 16
	// maxSteps ends one search through re-exports, which then leaves the name out.
	maxSteps = 256
	// stepCost is what one step of a search costs of a Set's budget beyond its bytes.
	stepCost = 64
	// readCost is what reading a byte of a source or contract costs of it.
	readCost = 4
)

// What find gives instead of a definition.
const (
	none   = -1
	unsure = -2
)

var (
	word       = regexp.MustCompile(`[\p{L}_][\p{L}\p{N}_]*`)
	ghostStart = regexp.MustCompile(`\bghost\s*\{`)
	rustTyped  = regexp.MustCompile(`([\p{L}_][\p{L}\p{N}_]*)\s*:(?:[^:]|$)`)
	rustBound  = regexp.MustCompile(
		`\blet\b(?:[^=;]|\.\.=)*|\bfor\b(?:[^{;]|\{[^{}]*\})*?\bin\b`,
	)
	rustHead = regexp.MustCompile(`\b(?:fn\s+\w+|impl|trait)`)
	// notRust finds what stands between two bars in a contract and never in a closure's head.
	notRust = regexp.MustCompile(`↦|\b(?:requires|ensures|total_if|panics_only_if|invariant)\b`)
	// rustArms finds the arms of a "match" up to the arrow, with what stands before them.
	rustArms = regexp.MustCompile(`\bmatch\b|=>`)
)

// Ref is a name in a contract and the definition it points to.
type Ref struct {
	Text string
	// Path is the full path of a name in a library that the package does not declare. Def is
	// then empty.
	Path string
	Def  Def
	// At is the byte offset of Text in the contract.
	At int
}

// Resolve gives, for each contract of the Rust file source, each place of a name that surely
// points to a public definition of the package or into another library.
// The file is the source's path. It gives nothing where part of
// the package was skipped or the source is over MaxFileBytes, and nothing for a contract over
// MaxContractBytes.
func (s *Set) Resolve(file, source string, contracts ...string) [][]Ref {
	out := make([][]Ref, len(contracts))
	if len(s.Skipped) > 0 || len(source) > MaxFileBytes || !s.spend(readCost*len(source)) {
		return out
	}

	code := hook.RustCode(source)
	seen := map[string]string{}

	if dir, ok := s.home(file); ok && len(s.libs[dir]) == 1 {
		seen[specsDir] = root + "." + s.libs[dir][0] + "." + specsDir
	}

	s.ghostImports(code, seen)

	for name := range s.bound(code) {
		delete(seen, name)
	}

	for at, contract := range contracts {
		out[at] = s.links(seen, contract)
	}

	return out
}

// ghostImports adds the names that a Rust source brings for its contracts. One with two meanings
// gets none, and neither does any word of an import that is not understood.
func (s *Set) ghostImports(code string, seen map[string]string) {
	base, _, _ := strings.Cut(seen[specsDir], "."+specsDir)
	given := map[string]bool{}

	for _, words := range s.ghostBlocks(code) {
		all, known := bring(words, base)
		known = known && importing(words[0])

		for _, one := range all {
			if given[one.as] && seen[one.as] != one.path {
				one.path = ""
			}

			given[one.as], seen[one.as] = true, one.path
		}

		if !known {
			for _, one := range words {
				given[one.text], seen[one.text] = true, ""
			}
		}
	}
}

// ghostBlocks gives the words of each ghost block that may hold an import.
func (s *Set) ghostBlocks(code string) [][]token {
	var out [][]token

	end := 0

	for _, loc := range ghostStart.FindAllStringIndex(code, -1) {
		// A block inside one that was read is part of it.
		if loc[1] < end {
			continue
		}

		size := until(code[loc[1]:], "}")
		if !s.spend(size) {
			break
		}

		end = loc[1] + size

		words := split(code[loc[1]:end])
		if len(words) > 0 && words[0].text == wordPub {
			words = words[1:]
		}

		if slices.ContainsFunc(words, importing) {
			out = append(out, words)
		}
	}

	return out
}

func importing(one token) bool { return one.text == wordUse || one.text == wordFrom }

func mark(out map[string]bool, names []string) {
	for _, name := range names {
		out[name] = true
	}
}

// bound gives every name that the Rust source may bind, wherever it does.
func (s *Set) bound(code string) map[string]bool {
	out := map[string]bool{"result": true, "self": true, "Self": true, "io": true}
	maps.Copy(out, s.ghosts)

	for _, found := range rustTyped.FindAllStringSubmatch(code, -1) {
		out[found[1]] = true
	}

	binding := append(patterns(code), rustBound.FindAllString(code, -1)...)

	end := 0

	for _, loc := range rustHead.FindAllStringIndex(code, -1) {
		// A head inside one that was taken is part of it.
		if loc[1] < end {
			continue
		}

		size := until(code[loc[1]:], ";{")
		if !s.spend(size) {
			break
		}

		end = loc[1] + size
		binding = append(binding, code[loc[1]:end])
	}

	for _, text := range binding {
		mark(out, word.FindAllString(text, -1))
	}

	return out
}

// patterns gives the texts that may be the head of a closure or an arm of a "match".
func patterns(code string) []string {
	var out []string

	bars := strings.Split(code, "|")
	for _, text := range bars[1:] {
		if until(text, ";") == len(text) && !notRust.MatchString(text) {
			out = append(out, text)
		}
	}

	from := 0

	for _, loc := range rustArms.FindAllStringIndex(code, -1) {
		if code[loc[0]] == '=' {
			out = append(out, code[from:loc[0]])
		}

		from = loc[1]
	}

	return out
}

// until gives where one of the characters of stop first stands in no bracket.
func until(code, stop string) int {
	depth := 0

	for at, char := range code {
		if depth <= 0 && strings.ContainsRune(stop, char) {
			return at
		}

		switch char {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
		}
	}

	return len(code)
}

func (s *Set) links(seen map[string]string, contract string) []Ref {
	if len(contract) > MaxContractBytes || !s.spend(readCost*len(contract)) {
		return nil
	}

	var out []Ref

	code, _ := hook.ReadAntt(hook.RustCode(contract))
	tokens := split(code)
	done := binders(tokens)

	for _, one := range tokens {
		head, rest, _ := strings.Cut(one.text, ".")

		path := seen[head]
		if path == "" || done[head] || done[one.text] || !whole(contract, code, one) ||
			!s.spend(len(path)+len(rest)) {
			continue
		}

		if ref, ok := s.ref(strings.TrimSuffix(path+"."+rest, ".")); ok {
			ref.Text, ref.At = one.text, one.at
			out = append(out, ref)
		}
	}

	return out
}

// ref says what a full path leads to, and false where that gets no link.
func (s *Set) ref(path string) (Ref, bool) {
	var out Ref

	parts, steps := strings.Split(path, "."), 0

	switch at := s.follow("", parts, &steps); {
	case at >= 0:
		out.Def = s.all[at]
	case at == none && s.foreign(parts):
		out.Path = path
	default:
		return out, false
	}

	return out, true
}

// foreign tells whether a path leads into a library that the package does not declare.
func (s *Set) foreign(parts []string) bool {
	if s.partial || len(parts) <= pathEnd || parts[0] != root {
		return false
	}

	library, _, _ := strings.Cut(parts[1], "@")

	return s.own[library] == 0
}

// Libraries gives the names of the libraries that the package declares exactly once. It is sure
// only where no other can be among them: everything was read and no name is declared twice.
func (s *Set) Libraries() ([]string, bool) {
	var names []string

	sure := !s.partial && len(s.Skipped) == 0

	for name, count := range s.own {
		if count == 1 {
			names = append(names, name)
		} else {
			sure = false
		}
	}

	slices.Sort(names)

	return names, sure
}

// Find gives the one public definition that a full path surely leads to. It gives none where part
// of the package was skipped.
func (s *Set) Find(path string) (Def, bool) {
	var empty Def

	if len(s.Skipped) > 0 || utf8.RuneCountInString(path) > pathEnd*maxWord {
		return empty, false
	}

	steps := 0

	at := s.follow("", strings.Split(path, "."), &steps)
	if at < 0 {
		return empty, false
	}

	return s.all[at], true
}

// joined adds the shorter list to the longer one, so that nested brackets cost no more than flat.
func joined(one, two []string) []string {
	if len(one) < len(two) {
		one, two = two, one
	}

	return append(one, two...)
}

// whole tells that a word within the limit stands in the contract as it is read, with nothing
// blanked in it or right after it, such as an escaped name or what looks like a Rust literal after
// a prime.
func whole(contract, code string, one token) bool {
	if tooLong(one) {
		return false
	}

	end := min(one.at+len(one.text)+1, len(code))

	return contract[one.at:end] == code[one.at:end]
}

// binders gives the undotted words that may be variables of a contract: those before a colon, an
// equals sign, an arrow of a case or the dot of a binder.
func binders(tokens []token) map[string]bool {
	out := map[string]bool{}

	var run []string

	var outer [][]string

	typed := false

	for _, one := range tokens {
		switch one.text {
		case ":", "=", "↦", "←", ".":
			mark(out, run)

			run, typed = nil, one.text == ":"
		case "→", "×", "≡", "λ", "∀", "∃", "Σ", "let", "in", ";":
			run, typed = nil, false
		case "(", "{", "⦃":
			outer = append(outer, run)
			run, typed = nil, false
		case ")", "}", "⦄":
			if typed {
				run, typed = nil, false
			}

			if len(outer) > 0 {
				run = joined(outer[len(outer)-1], run)
				outer = outer[:len(outer)-1]
			}
		default:
			if !strings.Contains(one.text, ".") {
				run = append(run, one.text)
			}
		}
	}

	return out
}

// follow gives the one definition that a path leads to from a module, or says that there is none or
// no certainty.
func (s *Set) follow(from string, parts []string, steps *int) int {
	*steps++
	if *steps > maxSteps || len(parts) > maxParts || !s.spend(stepCost+len(from)) {
		return unsure
	}

	mod := s.modules[from]
	if mod == nil {
		return s.below(from, parts, steps)
	}

	best := either(s.inside(mod, parts, steps), s.below(from, parts, steps))
	if best != none || mod.hidden[parts[0]] || s.modules[from+"."+parts[0]] != nil {
		return best
	}

	return s.through(mod, parts, steps)
}

// through looks in what a module brings by globs.
func (s *Set) through(mod *module, parts []string, steps *int) int {
	best := none
	for _, module := range mod.globs {
		best = either(best, s.follow("", append(strings.Split(module, "."), parts...), steps))
	}

	if best != none && mod.opaque {
		return unsure
	}

	return best
}

// below looks in the module under another one that the first part names.
func (s *Set) below(from string, parts []string, steps *int) int {
	if len(parts) == 1 {
		return none
	}

	return s.follow(strings.TrimPrefix(from+"."+parts[0], "."), parts[1:], steps)
}

// either gives what two ways lead to, which has to be the same thing.
func either(one, two int) int {
	switch {
	case one == two || two == none:
		return one
	case one == none:
		return two
	default:
		return unsure
	}
}

// inside looks among what a module declares and brings by name.
func (s *Set) inside(mod *module, parts []string, steps *int) int {
	index, declared := mod.names[strings.Join(parts, ".")]
	path, passed := mod.pubs[parts[0]]

	switch {
	case mod.closed, declared && passed:
		return unsure
	case declared:
		return index
	case mod.words[parts[0]]:
		return unsure
	case passed:
		return s.follow("", append(strings.Split(path, "."), parts[1:]...), steps)
	default:
		return none
	}
}
