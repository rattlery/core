package claims

import (
	"regexp"
	"strings"
)

// limit is a spec that only adds to what the other clauses and the crate's mark say.
var limit = regexp.MustCompile(`(?s)^\s*λ\s+\S+\.\s+limited_to\s.*\sthis-clauses\s+\S+\s*$`)

// reading tells what a brace opens.
type reading int

const (
	asRust reading = iota
	asAntt
	asEither
)

// brace opens a clause or a ghost block, which hold AnTT, or a block of Rust.
func (r *reader) brace() {
	found, how := r.clause()
	if how != asRust && r.marking.level > 0 {
		r.either(found, allBrackets)

		return
	}

	switch how {
	case asAntt:
		r.antt(found)
	case asEither:
		r.either(found, onlyBraces)
	case asRust:
		r.block()
	default:
	}
}

func (r *reader) block() {
	top := r.top()

	if top.bound {
		into := newFrame("", top.owner)
		into.level = r.pos
		r.enter(into, "{")

		return
	}

	if top.where && top.angle == 0 {
		top.where = false
	}

	if top.sig == nil || top.angle > 0 {
		into := newFrame(top.item, top.owner)
		into.given = top.bounds

		if top.item != "" {
			header := strings.Fields(string(r.out[top.start:r.pos]))
			into.home = top.home + " " + strings.Join(header, " ")
		}

		r.enter(into, "{")

		return
	}

	own := top.sig
	own.body, top.sig, top.angle, top.binder = true, nil, 0, 0

	if r.outer.open == 0 {
		r.outer = outermost{
			open: r.pos, level: len(r.frames), kept: len(r.functions),
		}
	}

	r.enter(newFrame("", own), "{")
}

func (r *reader) afterGhost() bool {
	return r.back(1).is(wordGhost) ||
		r.back(1).is(":", "=") && r.back(third).is(wordGhost) ||
		r.back(1).is("=") && r.back(second).kind == tokenAntt ||
		r.back(1).kind == tokenLiteral && r.back(second).is(wordFor)
}

func (r *reader) clause() (clause, reading) {
	none := clause{kind: "", name: "", body: "", star: false}

	if r.afterGhost() {
		if r.back(third).is(wordGhost) && r.top().sig != nil {
			none.kind, none.name = wordGhost, r.back(second).text
		}

		return none, asAntt
	}

	if found, ok := r.keyword(1); ok {
		return found, asAntt
	}

	if !r.back(1).ident() {
		return none, asRust
	}

	if found, ok := r.keyword(second); ok {
		found.name = r.back(1).text

		return found, asAntt
	}

	for at := 1; at <= second; at++ {
		if how := r.contextual(at); how != asRust {
			none.kind = r.back(at).text

			return none, how
		}
	}

	return none, asRust
}

func (r *reader) keyword(place int) (clause, bool) {
	star := r.back(place).is("*")
	if star {
		place++
	}

	return clause{kind: r.back(place).text, name: "", body: "", star: star},
		r.back(place).is(kindRequires, kindEnsures)
}

// contextual reads a clause word that may also be a name.
func (r *reader) contextual(place int) reading {
	top, prev := r.top(), r.back(place+1)

	switch {
	case !r.back(place).clauseWord():
		return asRust
	case top.sig != nil:
		if top.angle > 0 || r.typed(place+1) {
			return asRust
		}

		return asAntt
	case prev.kind == tokenAntt, prev.is("async", "_"),
		prev.is("move") && r.back(place+second).is("async"), prev.is("!") && r.back(place+second).is("->"):
		return asAntt
	case prev.ident(), prev.kind == tokenLifetime,
		prev.is("Self", ")", "]", "}", ">", ">>", "!", "|", "||"):
		return asEither
	default:
		return asRust
	}
}

// typed tells whether the word after this token is a type and no clause.
func (r *reader) typed(at int) bool {
	prev := r.back(at)

	return prev.kind == tokenBinder || prev.is("->", "::", "&", "&&", "mut", "const") ||
		prev.kind == tokenLifetime && r.back(at+1).is("&", "&&")
}

func (r *reader) antt(found clause) {
	end := anttEnd(r.text, r.pos)
	if end < 0 {
		r.stop(noEnd)

		return
	}

	if own := r.top().sig; own != nil && r.back(1).kind == tokenLiteral {
		own.processor = r.text[r.back(1).at:r.pos]
	}

	found.body = r.text[r.pos+1 : end-1]
	r.note(found)
	r.hide(r.pos, end)
	r.push(tokenAntt, "", r.pos)
	r.pos = end
}

// note keeps a clause of a function, and what a closure's clause says of the function around it.
func (r *reader) note(found clause) {
	into := r.top().sig
	if into != nil {
		into.clauses = append(into.clauses, found)
	} else {
		into = r.top().owner
	}

	if into != nil {
		into.mayPanic = into.mayPanic || found.kind == kindPanics
		into.mayRun = into.mayRun || found.kind == kindTotalIf
		into.spec = into.spec || found.kind == kindSpec &&
			(r.top().sig == nil || !limit.MatchString(maskAntt(found.body)))
	}
}

// prove reads the arguments of prove!, which are AnTT where a statement may stand and those of an
// ordinary macro between items. In an attribute it can be either.
func (r *reader) prove() {
	found := clause{kind: "", name: "", body: "", star: false}

	if r.top().within != "" || r.marking.level > 0 {
		r.either(found, allBrackets)

		return
	}

	end := anttEnd(r.text, r.pos)
	if end < 0 {
		r.stop(noEnd)

		return
	}

	r.group(found, end)
}

// group passes over text in braces that stay.
func (r *reader) group(found clause, end int) {
	r.note(found)
	r.hide(r.pos+1, end-1)
	r.push(tokenPunct, "}", r.pos)
	r.ended()
	r.pos = end
}

// either passes over braces that end at one place as Rust and as AnTT. Where they do not, nothing
// tells what follows, up to the end of the function.
func (r *reader) either(found clause, brackets string) {
	within := r.bodyEnd()
	if within < 0 {
		r.hide(r.outer.open+1, len(r.text))
		r.functions = r.functions[:r.outer.kept]
		r.stop(noEnd)

		return
	}

	end := anttEnd(r.text[:within], r.pos)
	if end > 0 && end == rustEnd(r.text[:end], r.pos, brackets, func(int, int) {}) {
		r.group(found, end)

		return
	}

	if r.outer.open == 0 {
		r.stop(noEnd)

		return
	}

	r.doubt(twoWays)
	r.hide(r.outer.open+1, within-1)
	r.functions = r.functions[:r.outer.kept]
	r.frames = r.frames[:r.outer.level]
	r.outer = outermost{open: 0, level: 0, kept: 0}
	r.marking = marking{at: 0, level: 0}
	r.push(tokenPunct, "}", within-1)
	r.boundary()
	r.pos = within
}

// bodyEnd gives where the outermost function ends, or the file when there is none around.
func (r *reader) bodyEnd() int {
	if r.outer.open == 0 {
		return len(r.text)
	}

	if r.closes == nil {
		r.closes = rustCloses(r.text)
	}

	if end := r.closes[r.outer.open+1]; end <= len(r.text) {
		return end
	}

	return -1
}
