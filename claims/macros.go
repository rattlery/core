package claims

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// bzl is what one .bzl file of the package holds.
type bzl struct {
	loads []string
	// open says that it may declare a library, or loads what cannot be read.
	open bool
}

// declares finds what gives a target the name of a library: the rule, an alias, or a rule that
// passes on what a library gives.
var declares = regexp.MustCompile(`\b(rattle_library|alias|getattr|CrateInfo)\b`)

func mayDeclare(text string) bool {
	return declares.MatchString(text) || escapedLoad.MatchString(text)
}

func readModule(text string) bzl {
	scan := tokens(text)
	out := bzl{
		loads: nil,
		open:  scan.broken > 0 || mayDeclare(text),
	}

	for index, word := range scan.words {
		if word.quoted || word.text != loadStatement || !follows(scan.words, index) {
			continue
		}

		if index+2 < len(scan.words) && scan.words[index+2].quoted {
			out.loads = append(out.loads, scan.words[index+2].text)
		} else {
			out.open = true
		}
	}

	return out
}

// declaresNoLibrary tells the repositories whose macros declare no rattle_library.
func declaresNoLibrary(module string) bool {
	return module == rulesFile || slices.ContainsFunc(
		[]string{
			"@bazel_tools//", "@bazel_skylib//", "@platforms//",
			"@rules_cc//", "@rules_python//", "@rules_shell//",
		},
		func(prefix string) bool { return strings.HasPrefix(module, prefix) },
	)
}

// mainRepository gives the starts of a label that names this module by its own repository.
func mainRepository() []string { return []string{"@@//", "@//"} }

// mainRepo writes a label of "@//" or "@@//", which name this module, from "//".
func mainRepo(text string) string {
	for _, main := range mainRepository() {
		if rest, ok := strings.CutPrefix(text, main); ok {
			return "//" + rest
		}
	}

	return text
}

// moduleFile gives the path of the .bzl file that a load in the package pkg names, or "" when
// that is no file of the archive.
func moduleFile(loaded, pkg string) string {
	loaded = mainRepo(loaded)

	if name, ok := strings.CutPrefix(loaded, ":"); ok {
		return path.Join(pkg, name)
	}

	rest, rooted := strings.CutPrefix(loaded, "//")
	pkg, name, named := strings.Cut(rest, ":")

	if !rooted || !named {
		return ""
	}

	return path.Join(pkg, name)
}

// spread marks each .bzl file that may declare a library through one it loads.
func (s *shipped) spread() {
	users := s.users()

	var queue []string

	for rel, file := range s.files {
		if file.open {
			queue = append(queue, rel)
		}
	}

	for len(queue) > 0 {
		last := queue[len(queue)-1]
		queue = queue[:len(queue)-1]

		for _, user := range users[last] {
			if file := s.files[user]; !file.open {
				file.open = true
				s.files[user] = file
				queue = append(queue, user)
			}
		}
	}
}

// users gives the .bzl files that load each one, and marks those that load from elsewhere.
func (s *shipped) users() map[string][]string {
	users := map[string][]string{}

	for rel, file := range s.files {
		pkg := s.packageOf(rel)

		for _, loaded := range file.loads {
			target := moduleFile(loaded, pkg)
			if _, known := s.files[target]; known {
				users[target] = append(users[target], rel)
			} else {
				file.open = file.open || !declaresNoLibrary(loaded)
			}
		}

		s.files[rel] = file
	}

	return users
}

// packageOf gives the nearest folder above a file that has a BUILD file.
func (s *shipped) packageOf(rel string) string {
	pkg := above(rel)
	for pkg != "" && !slices.ContainsFunc(s.held, func(one held) bool { return one.rel == pkg }) {
		pkg = above(pkg)
	}

	return pkg
}

// mayDeclare tells whether a macro of a module can declare a library. One that is not among the
// files read, such as one in a nested module, can.
func (s *shipped) mayDeclare(loaded, pkg string) bool {
	if loaded == "" {
		return len(s.macros) > 0
	}

	file, known := s.files[moduleFile(loaded, pkg)]

	return known && file.open || !known && !declaresNoLibrary(loaded)
}

// above gives the folder that holds a file or a folder, and "" for the root.
func above(rel string) string {
	if folder := path.Dir(rel); folder != "." {
		return folder
	}

	return ""
}
