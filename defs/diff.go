package defs

import (
	"maps"
	"slices"
	"strings"
)

// Change is a definition of both versions that means something else, or may, in the later one.
type Change struct {
	Name string
	// Through is what changed among the things this one uses: a definition or an import. It is
	// empty where the text itself changed.
	Through string
}

// Report is what Diff found. Nothing changed only where all three are empty. What other packages
// hold is not compared.
type Report struct {
	Changes []Change
	// Removed are the definitions that the later version does not have.
	Removed []string
	// Incomplete says, for people to read, what was not understood and may have changed. Where it
	// is not empty, a definition that is not listed is not known to be unchanged.
	Incomplete []string
}

// spot is a word in one file, or in all of them where module is empty. The empty word stands for
// all that is in the file.
type spot struct{ module, word string }

type comparison struct {
	sides [2]*Set
	users map[spot][]string
	// through has the pieces that changed, each with what it changed by.
	through map[string]string
	// words are those that may mean something else, each with what changed it.
	words map[spot]string
	queue []spot
	globs map[spot]bool
	why   []string
	left  int
}

// Diff compares every definition, import and text that was not understood in two versions, without
// white space and comments. What changed makes each of its names suspect, and all that mentions a
// suspect name is changed too. It goes by the spelling of a name alone, so it may list too much.
func Diff(before, after *Set) Report {
	work := compare(before, after)
	all := maps.Clone(before.nodes)
	maps.Copy(all, after.nodes)

	same := func(one, two *node) bool { return one.text == two.text }

	for _, key := range slices.Sorted(maps.Keys(all)) {
		if !slices.EqualFunc(before.nodes[key], after.nodes[key], same) {
			work.changed(key, "")
		}
	}

	for next := 0; next < len(work.queue) && work.left > 0; next++ {
		heat := work.queue[next]

		users := work.users[heat]
		slices.Sort(users)

		for _, user := range slices.Compact(users) {
			work.left--
			work.changed(user, work.words[heat])
		}
	}

	if work.left <= 0 {
		work.why = append(work.why, "the versions take too long to compare")
	}

	return work.report()
}

func compare(before, after *Set) *comparison {
	work := &comparison{
		sides: [2]*Set{before, after}, users: map[spot][]string{}, through: map[string]string{},
		words: map[spot]string{}, queue: nil, globs: map[spot]bool{},
		why: slices.Concat(before.Skipped, after.Skipped), left: budget,
	}

	for _, label := range before.outside {
		if _, kept := slices.BinarySearch(after.outside, label); !kept {
			work.why = append(work.why, "a dependency in a BUILD file is gone: "+label)
		}
	}

	for _, side := range work.sides {
		for key, nodes := range side.nodes {
			for _, one := range nodes {
				for _, word := range append(one.uses, "") {
					for _, module := range []string{one.module, ""} {
						at := spot{module: module, word: word}
						work.users[at] = append(work.users[at], key)
					}
				}
			}
		}
	}

	return work
}

func (c *comparison) changed(key, through string) {
	if _, done := c.through[key]; done {
		return
	}

	c.through[key] = through

	for _, side := range c.sides {
		for _, one := range side.nodes[key] {
			c.spread(key, one)
		}
	}
}

// spread makes suspect what a changed piece gives a meaning to.
func (c *comparison) spread(key string, one *node) {
	name, module := one.text, one.module
	if one.def {
		name = key
	} else if key == rustWord {
		name = "the Rust source"
	}

	if one.pub {
		module = ""
	}

	for _, word := range one.known {
		c.suspect(spot{module: module, word: word}, name)
	}

	if one.glob != "" {
		c.everything(module, one.glob, name)
	}

	if c.through[key] == "" && c.instance(one.brings) && (!one.pub || c.lasting(one)) {
		c.whole(module, name)
	}
}

func (c *comparison) suspect(at spot, name string) {
	if _, done := c.words[at]; !done {
		c.words[at] = name
		c.queue = append(c.queue, at)
	}
}

// whole makes all of a file suspect, or says so where what changed may reach any file.
func (c *comparison) whole(module, name string) {
	if module == "" {
		c.why = append(c.why, "an import changed that may bring more than its name: "+name)
	} else {
		c.suspect(spot{module: module, word: ""}, name)
	}
}

// everything makes each name of a module suspect in a file, and of the modules below it.
func (c *comparison) everything(file, module, name string) {
	at := spot{module: file, word: module}
	if c.globs[at] {
		return
	}

	c.globs[at] = true

	if c.sides[0].modules[module] == nil && c.sides[1].modules[module] == nil {
		c.whole(file, name)
	}

	for _, side := range c.sides {
		c.left -= len(side.modules)

		for path, one := range side.modules {
			if c.left <= 0 || path != module && !strings.HasPrefix(path, module+".") {
				continue
			}

			c.brought(file, one, name)

			for _, next := range one.globs {
				c.everything(file, next, name)
			}
		}
	}
}

func (c *comparison) brought(file string, from *module, name string) {
	for _, word := range slices.AppendSeq(slices.Collect(maps.Keys(from.pubs)), maps.Keys(from.names)) {
		for _, part := range matched(strings.Split(word, ".")) {
			c.left--
			c.suspect(spot{module: file, word: part}, name)
		}
	}
}

// instance tells whether an import may bring an instance, which works without being mentioned.
func (c *comparison) instance(brings string) bool {
	module, name, _ := strings.CutLast(brings, ".")
	known := brings == ""

	for _, side := range c.sides {
		from := side.modules[module]
		if side.instances[name] || name == glob && from.passes() {
			return true
		}

		if from != nil {
			_, declared := from.names[name]
			known = known || declared || name == glob
		}
	}

	return !known
}

// lasting tells whether both versions have the file of a piece. What is in a new file reaches no
// other without a new import there.
func (c *comparison) lasting(one *node) bool {
	return c.sides[0].modules[one.module] != nil && c.sides[1].modules[one.module] != nil
}

func (c *comparison) report() Report {
	before, after := c.sides[0], c.sides[1]
	out := Report{Changes: nil, Removed: nil, Incomplete: c.why}

	for _, key := range slices.Sorted(maps.Keys(c.through)) {
		old, now := before.nodes[key], after.nodes[key]

		switch {
		case len(old) == 0 || !old[0].def:
		case len(now) == 0:
			out.Removed = append(out.Removed, key)
		default:
			out.Changes = append(out.Changes, Change{Name: key, Through: c.through[key]})
		}

		for _, one := range slices.Concat(old, now) {
			if one.why != "" && c.lasting(one) {
				out.Incomplete = append(out.Incomplete, one.why)
			}
		}
	}

	slices.Sort(out.Incomplete)
	out.Incomplete = slices.Compact(out.Incomplete)

	return out
}

// spacing leaves out other white space, such as a no-break space, which AnTT may read as a name.
func spacing(char rune) bool { return strings.ContainsRune(" \r\n\x00", char) }

// squeezed gives a text without its blank lines and spare spaces. Indents stay, since they carry
// meaning, and so does all of a text with a string in it.
func squeezed(plain string) string {
	if strings.ContainsAny(plain, "\"«") {
		return plain
	}

	var out []byte

	for text := range strings.Lines(plain) {
		if words := strings.FieldsFunc(text, spacing); len(words) > 0 {
			body := strings.TrimLeftFunc(text, spacing)
			indent := text[:len(text)-len(body)]
			out = append(out, indent+strings.Join(words, " ")+"\n"...)
		}
	}

	return string(out)
}
