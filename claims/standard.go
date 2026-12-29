package claims

import (
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// ToolchainPackage is the one package that is the Rattle source tree and so holds its own rules.
	ToolchainPackage = "rattlery/rattle-toolchain"
	// ToolchainTree is where that package holds the tree.
	ToolchainTree = "src/rattle"

	standardRules  = "//bazel:rules.bzl"
	standardFolder = "library"
	coreLibrary    = "core"
	filegroupRule  = "filegroup"
)

// IsToolchain reports whether name is ToolchainPackage, with or without its host.
func IsToolchain(name string) bool {
	return name == ToolchainPackage || name == "github.com/"+ToolchainPackage
}

// Published plans the files of the package under root. name is the one the hub holds the package
// under, which only its owner can publish to, since it decides which rules apply.
func Published(name, root string, opts ...Options) (Bundle, error) {
	if IsToolchain(name) {
		return Standard(filepath.Join(root, filepath.FromSlash(ToolchainTree)))
	}

	return Package(root, opts...)
}

// StandardLibraries names the folders under library/ of the Rattle source tree.
func StandardLibraries() []string {
	return []string{"access", "alloc", "arena", "bump", coreLibrary, "global", "heap", "os", "std"}
}

// StandardFolders names what a standard library's build reads besides its BUILD file.
func StandardFolders() []string { return []string{srcDir, "specs", lemmasDir, "proofs"} }

// Standard plans Rattle's own standard library in the Rattle source tree at root. Its rules let
// a library do what an ordinary package must not, so never plan a package's own code with it.
func Standard(root string) (Bundle, error) {
	walk := newClosure(root, map[label]bool{})
	walk.standard = true

	wanted := make([]label, 0, len(StandardLibraries()))

	for _, name := range StandardLibraries() {
		want := label{pkg: path.Join(standardFolder, name), name: name}

		err := linked(root, want.pkg)
		if err != nil {
			return Bundle{}, err
		}

		walk.claims[want] = true
		wanted = append(wanted, want)
	}

	return bundle(walk, wanted, nil)
}

// linked refuses a symbolic link, which could put another folder's files in a library's place.
func linked(root, pkg string) error {
	err := filepath.WalkDir(
		filepath.Join(root, filepath.FromSlash(pkg)),
		func(_ string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			if entry.Type()&fs.ModeSymlink != 0 {
				return refuse("//%s holds a symbolic link", pkg)
			}

			return nil
		},
	)
	if err != nil {
		return refuse("//%s: %v", pkg, err)
	}

	return nil
}

func (l *lexer) group() error {
	for depth := 1; depth > 0; {
		got, err := l.next()

		switch {
		case err != nil:
			return err
		case got.quoted:
		case got.text == "":
			return errSyntax
		case got.text == "(":
			depth++
		case got.text == ")":
			depth--
		default:
		}
	}

	return nil
}

func withCore(calls []call) []call {
	for idx := range calls {
		lib := &calls[idx]
		if lib.rule != libraryRule || lib.text(attrName) == coreLibrary {
			continue
		}

		if core, given := lib.args[attrUsesCore]; given && core.str != pyTrue {
			continue
		}

		below := "//" + path.Join(standardFolder, coreLibrary)
		deps := slices.DeleteFunc(slices.Clone(lib.list("deps")), func(dep string) bool {
			return strings.TrimSuffix(dep, ":"+coreLibrary) == below
		})
		lib.args["deps"] = value{str: "", list: append(deps, below), kind: kindList, respelt: false}
	}

	return calls
}
