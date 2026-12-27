package claims

import (
	"regexp"
	"slices"
	"strings"
)

var macroToken = regexp.MustCompile(`\w+|::|!=|=>|->|&&|\S`)

const (
	openers = "([{"
	closers = ")]}"
	// repClose and repCloseTT close a repetition, with its separator and its operator.
	repClose   = ")*"
	repCloseTT = ")**"
	opensTT    = "$(*"
)

// useState is where a scan for macro_use stands.
type useState int

const (
	useSought useState = iota
	useInAttribute
	useBeforeItem
	useInGroup
	useForeign
)

// foreignMacroUse tells whether a macro_use stands on anything but a module of the crate.
func foreignMacroUse(text string) bool {
	if !strings.Contains(text, "macro_use") {
		return false
	}

	scan := useScan{state: useSought, depth: 0}

	for _, token := range macroToken.FindAllString(text, -1) {
		switch scan.state {
		case useSought:
			if token == "macro_use" {
				scan = useScan{state: useInAttribute, depth: 0}
			}
		case useInAttribute:
			scan = leaveAttribute(token, scan.depth)
		case useBeforeItem:
			scan = pastAttributes(token)
		case useInGroup:
			scan = leaveGroup(token, scan.depth)
		case useForeign:
			return true
		default:
		}
	}

	return scan.state == useForeign
}

// useScan is the state of such a scan and how deep in brackets it is.
type useScan struct {
	state useState
	depth int
}

// pastAttributes looks past the attributes and the pub(..) that may stand before the item.
func pastAttributes(token string) useScan {
	switch token {
	case "#", "pub":
		return useScan{state: useBeforeItem, depth: 0}
	case "[", "(":
		return useScan{state: useInGroup, depth: 1}
	case wordMod:
		return useScan{state: useSought, depth: 0}
	default:
		return useScan{state: useForeign, depth: 0}
	}
}

func leaveGroup(token string, depth int) useScan {
	depth += step(token)
	if depth == 0 {
		return useScan{state: useBeforeItem, depth: 0}
	}

	return useScan{state: useInGroup, depth: depth}
}

// leaveAttribute goes on to the end of the attribute, also out of the list of a cfg_attr.
func leaveAttribute(token string, depth int) useScan {
	switch {
	case depth > 0 || step(token) > 0:
		return useScan{state: useInAttribute, depth: depth + step(token)}
	case token == "]":
		return useScan{state: useBeforeItem, depth: 0}
	case token == "}":
		return useScan{state: useSought, depth: 0}
	default:
		return useScan{state: useInAttribute, depth: 0}
	}
}

func step(token string) int {
	switch {
	case len(token) == 1 && strings.Contains(openers, token), token == "$(", token == opensTT:
		return 1
	case len(token) == 1 && strings.Contains(closers, token),
		token == repClose,
		token == repCloseTT:
		return -1
	default:
		return 0
	}
}

// splitting is what the rules of a macro may do to make a call whose macro the source does not show.
type splitting struct {
	// written says that a transcriber has such a call, and assembled that it has one once a ! is
	// passed to it, which bang says it does itself.
	written   bool
	assembled bool
	bang      bool
}

// splitsCall tells whether a macro_rules may put a call of a macro together from its fragments.
func splitsCall(group string) splitting {
	tokens := joinDollars(macroToken.FindAllString(group, -1))
	loose := looseNames(tokens)
	markRepetitions(tokens, loose)

	walk := transcribers{tokens: tokens, depth: 0, inside: false, fragment: false}
	found := splitting{written: false, assembled: false, bang: false}

	for pos := range tokens {
		if walk.at(pos) && pos+1 < len(tokens) {
			walk.look(pos, loose, &found)
		}
	}

	return found
}

// transcribers walks the rules of a macro and says what stands in the text that one writes.
type transcribers struct {
	tokens []string
	depth  int
	inside bool
	// fragment says that the last name of the path so far came from a fragment.
	fragment bool
}

func (t *transcribers) at(pos int) bool {
	token := t.tokens[pos]
	if !t.inside && step(token) > 0 && t.depth == 1 && pos > 0 && t.tokens[pos-1] == "=>" {
		t.inside, t.fragment = true, false
	}

	t.depth += step(token)
	t.inside = t.inside && t.depth > 1

	return t.inside
}

func (t *transcribers) look(pos int, loose func(string) bool, found *splitting) {
	now := neighbours{prev: t.tokens[pos-1], token: t.tokens[pos], next: t.tokens[pos+1]}
	t.follow(now)

	found.bang = found.bang || now.token == "!" && loneBang(now.prev, now.next)

	// An @ marks a rule of the macro's own, and its name is no path.
	marked := pos > 1 && t.tokens[pos-2] == "@"
	if marked || !now.splits(t.fragment, loose) {
		return
	}

	found.add(now.token, t.tokens[max(pos-second, 0)])
}

func (t *transcribers) follow(now neighbours) {
	part := isFragment(now.token)
	if part || isWord(now.token[0]) && now.prev != "::" {
		t.fragment = part
	}
}

// add keeps a call that is put together. A ! that stands there, or a path that goes on into
// fragments, needs no ! passed in.
func (s *splitting) add(token, before string) {
	if token == "!" || before == "::" && strings.HasPrefix(token, "$") && token != opensTT {
		s.written = true
	} else {
		s.assembled = true
	}
}

// loneBang tells whether a ! is passed on by itself, as no operator or call is.
func loneBang(prev, next string) bool {
	closed := next == "," || len(next) == 1 && strings.Contains(closers, next)
	opened := len(prev) == 1 && strings.Contains(openers, prev)
	group := len(next) == 1 && strings.Contains(openers, next)

	return closed || opened && group || isName(prev) && !group
}

// passesABang tells whether a call gives a ! to a macro that may make a call with it.
func passesABang(arguments, name string) bool {
	if !strings.Contains(arguments, "!") {
		return false
	}

	tokens := append(macroToken.FindAllString(arguments, -1), "")
	around := argumentsOf{isPlain(name)}
	prev, before := "", ""

	for pos, token := range tokens[:len(tokens)-1] {
		if token == "!" && !around.plain() && prev != "#" && !callsPlain(prev, tokens[pos+1]) {
			return true
		}

		around = around.after(before, prev, token)
		before, prev = prev, token
	}

	return false
}

// argumentsOf says for each open bracket whether it stands in the call of a plain macro.
type argumentsOf []bool

func (a argumentsOf) plain() bool { return a[len(a)-1] }

func (a argumentsOf) after(before, prev, token string) argumentsOf {
	switch {
	case step(token) > 0 && prev == "!" && isName(before):
		return append(a, isPlain(before))
	case step(token) > 0:
		return append(a, a.plain())
	case step(token) < 0 && len(a) > 1:
		return a[:len(a)-1]
	default:
		return a
	}
}

// callsPlain tells whether a ! between these calls a macro that writes nothing.
func callsPlain(prev, next string) bool {
	return isPlain(prev) && next != "" && strings.Contains(openers, next)
}

// neighbours are a token with those on either side.
type neighbours struct{ prev, token, next string }

// splits tells whether the ! or the path of a call may come from a fragment at this token.
func (n neighbours) splits(fragment bool, loose func(string) bool) bool {
	switch {
	case n.token == "!":
		return n.bangSplits(fragment)
	case n.token == opensTT:
		return n.named() || n.prev == "::"
	case n.token == repCloseTT:
		return n.takes()
	case strings.HasPrefix(n.token, "$") && n.token != "$(":
		return n.named() && n.passesOn() && loose(n.token)
	default:
		return false
	}
}

func (n neighbours) bangSplits(fragment bool) bool {
	return n.named() && (n.fromFragment() || fragment && n.group())
}

func (n neighbours) named() bool { return isName(n.prev) && n.prev != "macro_rules" }

func (n neighbours) group() bool { return len(n.next) == 1 && strings.Contains(openers, n.next) }

func (n neighbours) fromFragment() bool { return strings.HasPrefix(n.next, "$") }

// takes tells whether a group or a fragment comes next.
func (n neighbours) takes() bool { return n.group() || n.fromFragment() }

// passesOn tells whether what comes next may be what a call takes.
func (n neighbours) passesOn() bool {
	return n.takes() || n.next == repClose || n.next == repCloseTT
}

func isFragment(token string) bool {
	return token == repClose || token == repCloseTT ||
		len(token) > 1 && token[0] == '$' && token != "$(" && token != opensTT
}

// isName tells whether a token can be a part of a path, or stands for one.
func isName(token string) bool {
	if isFragment(token) {
		return true
	}

	return token != "" && isWord(token[0]) && !strings.Contains(rustKeywords, " "+token+" ")
}

// joinDollars makes one token of a $ and its name, and of the end of a repetition. A $crate is
// the word crate.
func joinDollars(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	repetitions := []bool{}

	for pos := 0; pos < len(tokens); pos++ {
		token := tokens[pos]

		switch {
		case token == "$" && pos+1 < len(tokens):
			pos++
			token = dollar(tokens[pos])

			if token == "$(" {
				repetitions = append(repetitions, true)
			}
		case token == "(":
			repetitions = append(repetitions, false)
		case token == ")" && len(repetitions) > 0:
			if repetitions[len(repetitions)-1] {
				token, pos = repClose, pos+operator(tokens[pos+1:])
			}

			repetitions = repetitions[:len(repetitions)-1]
		default:
		}

		out = append(out, token)
	}

	return out
}

func dollar(name string) string {
	if name == wordCrate {
		return name
	}

	return "$" + name
}

// operator gives how many tokens end a repetition. A separator stands before the operator where
// the next one is none.
func operator(after []string) int {
	if len(after) > 0 && !slices.Contains([]string{"*", "+", "?"}, after[0]) {
		return len([]string{"separator", "operator"})
	}

	return 1
}

// looseNames tells which fragments may hold a single ! : those of the kind tt, and those of no
// kind that can be told.
func looseNames(tokens []string) func(string) bool {
	trees, other := map[string]bool{}, map[string]bool{}

	for pos := 0; pos+len("$:k")-1 < len(tokens); pos++ {
		if strings.HasPrefix(tokens[pos], "$") && tokens[pos+1] == ":" {
			if tokens[pos+2] == "tt" {
				trees[tokens[pos]] = true
			} else {
				other[tokens[pos]] = true
			}
		}
	}

	return func(name string) bool { return trees[name] || !other[name] }
}

// repetition is one that is not yet closed, and whether it holds a loose fragment.
type repetition struct {
	at    int
	holds bool
}

// markRepetitions marks both ends of a repetition that holds a loose fragment.
func markRepetitions(tokens []string, loose func(string) bool) {
	var around []repetition

	for pos, token := range tokens {
		switch {
		case token == "$(":
			around = append(around, repetition{at: pos, holds: false})
		case token == repClose && len(around) > 0:
			last := around[len(around)-1]
			around = around[:len(around)-1]

			if last.holds {
				tokens[last.at], tokens[pos] = opensTT, repCloseTT

				hold(around)
			}
		case isFragment(token) && token != repCloseTT && loose(token):
			hold(around)
		default:
		}
	}
}

func hold(around []repetition) {
	if len(around) > 0 {
		around[len(around)-1].holds = true
	}
}
