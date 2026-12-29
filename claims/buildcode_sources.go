package claims

import (
	"path"
	"slices"
	"strings"
)

func librarySources() []string {
	return []string{attrSources, attrRoot, "crate_root", attrSpecs, attrProofs}
}

func (r *codeReader) ownSources(file *starFile, rule string, args map[string]span) map[string]bool {
	var keys []string

	from := r.stars[file.loads[rule]]

	switch {
	case rule == libraryRule:
		keys = librarySources()
	case from != nil && from.forwards[rule]:
		keys = []string{attrSources}
	default:
		return nil
	}

	own := map[string]bool{}

	for _, key := range keys {
		if got, ok := args[key]; ok {
			texts, _ := r.strings(file, got)
			for _, text := range texts {
				own[text] = true
			}
		}
	}

	if _, set := args[attrSources]; !set && rule == libraryRule {
		own["src/**"] = true
	}

	return own
}

func (r *codeReader) noteForwards(file *starFile) {
	for idx, from := range file.statements {
		until := len(file.words)
		if idx+1 < len(file.statements) {
			until = file.statements[idx+1]
		}

		if file.is(from, wordDef) && file.is(from+valueAt, "(") &&
			r.forwardsSources(file, file.match[from+valueAt], until) {
			file.forwards[file.words[from+1].text] = true
		}
	}
}

func (r *codeReader) forwardsSources(file *starFile, from, until int) bool {
	handed := r.handedToLibrary(file, from, until)
	found := false

	for pos := from; pos < until; pos++ {
		word := file.words[pos]

		switch {
		case word.quoted && word.text == attrSources:
			return false
		case isSign(word, attrSources) && !file.is(pos+1, "="):
			if !handed[pos] {
				return false
			}

			found = true
		default:
		}
	}

	return found
}

func (r *codeReader) handedToLibrary(file *starFile, from, until int) map[int]bool {
	handed := map[int]bool{}

	for pos := from; pos < until; pos++ {
		if isSign(file.words[pos], libraryRule) && file.is(pos+1, "(") {
			if got, ok := r.arguments(file, pos+1)[attrSources]; ok {
				handed[got.from] = true
			}
		}
	}

	return handed
}

func (r *codeReader) globbed(pkg, pattern string) []string {
	key := pkg + "\x00" + pattern
	if got, ok := r.matched[key]; ok {
		return got
	}

	if !r.spend(len(r.names) * (1 + len(pattern)/shortPattern)) {
		return nil
	}

	wanted := globs([]string{pattern})
	prefix := ""

	if pkg != "" {
		prefix = pkg + "/"
	}

	var out []string

	from, _ := slices.BinarySearch(r.names, prefix)

	for _, file := range r.names[from:] {
		rel, under := strings.CutPrefix(file, prefix)
		if !under {
			break
		}

		if wanted.MatchString(rel) {
			out = append(out, file)
		}
	}

	r.matched[key] = out

	return out
}

func rustSource(file string) bool {
	ext := path.Ext(file)

	return ext == extRt || ext == extRust
}
