package cargolist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"
)

// The check of the general rule reads the build files by itself, so that a fault of the builder's reader shows.
const (
	checkRattle = "Rattle.json"
	checkNotice = "RATTLERY-NOTICE"
	checkLabel  = "@rattle//library/"
	checkTop    = 3
)

type settings = map[string]any

func checkBazel(name string) bool {
	base := strings.ToLower(name[strings.LastIndex(name, "/")+1:])

	return strings.HasSuffix(base, ".bzl") || slices.Contains([]string{
		"build", "build.bazel", "module.bazel", "repo.bazel", "workspace", "workspace.bazel",
	}, base)
}

func sameValue(one, other any) bool {
	first, errFirst := json.Marshal(one)
	second, errSecond := json.Marshal(other)

	return errFirst == nil && errSecond == nil && bytes.Equal(first, second)
}

func checkFiles(prop *proposal, zipped, signed map[string][]byte) error {
	sum := sha256.Sum256(prop.archive)
	notice := string(zipped[checkNotice])

	if !strings.Contains(notice, prop.full) ||
		!strings.Contains(notice, hex.EncodeToString(sum[:])) ||
		zipped[checkRattle] == nil ||
		signed[checkNotice] != nil {
		return fault("the zip lacks Rattle.json or a notice of its own")
	}

	err := checkStored(zipped, signed)
	if err != nil {
		return err
	}

	return checkLeftOut(zipped, signed, notice)
}

func checkStored(zipped, signed map[string][]byte) error {
	for name, data := range zipped {
		if name == checkRattle || name == checkNotice {
			continue
		}

		original, was := signed[name]
		if !was || checkBazel(name) || !bytes.Equal(original, data) {
			return fault("the zip entry %q is not the signed file", name)
		}
	}

	return nil
}

func checkLeftOut(zipped, signed map[string][]byte, notice string) error {
	for name := range signed {
		_, there := zipped[name]
		if !there && (!checkBazel(name) || !strings.Contains(notice, "- "+name+" is left out.\n")) {
			return fault("the zip lacks %q", name)
		}
	}

	return nil
}

type rattleJSON struct {
	top    settings
	crates map[string]settings
}

func cratesOf(data []byte) (rattleJSON, error) {
	var top settings

	none := rattleJSON{top: nil, crates: nil}
	err := json.Unmarshal(data, &top)
	entries, isObject := top[keyCrates].(map[string]any)

	if err != nil || !isObject {
		return none, fault("a Rattle.json has no crates")
	}

	out := map[string]settings{}

	for name, entry := range entries {
		one, isObject := entry.(map[string]any)
		if !isObject {
			return none, fault("the crate %s is no object", name)
		}

		out[name] = one
	}

	return rattleJSON{top: top, crates: out}, nil
}

func checkGeneral(
	prop *proposal,
	short, version string,
	listed []string,
	zipped, signed map[string][]byte,
) error {
	err := checkFiles(prop, zipped, signed)
	if err != nil {
		return err
	}

	written, err := cratesOf(zipped[checkRattle])
	if err != nil {
		return err
	}

	top, crates := written.top, written.crates

	names := slices.Sorted(maps.Keys(crates))
	if len(top) != checkTop || top[keyName] != short || top[kindVersion] != version ||
		!slices.Equal(names, listed) {
		return fault("the name, version or crates of Rattle.json")
	}

	if signed[checkRattle] == nil {
		return checkLibraries(signed, crates)
	}

	own, err := cratesOf(signed[checkRattle])
	if err != nil || !sameValue(own.crates, crates) {
		return fault("the crates of Rattle.json are not the author's")
	}

	return nil
}

// Every rattle_library of the build files is a crate with its settings, and no other crate is there.
func checkLibraries(signed map[string][]byte, crates map[string]settings) error {
	err := checkRattleRepo(signed["MODULE.bazel"])
	if err != nil {
		return err
	}

	found := 0
	skipped := checkIgnored(signed[".bazelignore"])

	for _, name := range slices.Sorted(maps.Keys(signed)) {
		base, folder := path.Base(name), path.Dir(name)
		if base != buildShort && base != buildFile || skipped(folder) {
			continue
		}

		count, err := checkPackage(folder, string(signed[name]), signed, crates)
		if err != nil {
			return err
		}

		found += count
	}

	if found != len(crates) || found == 0 {
		return fault(
			"Rattle.json has %d crates and the build files %d libraries",
			len(crates),
			found,
		)
	}

	return nil
}

func checkPackage(
	folder, text string,
	signed map[string][]byte,
	crates map[string]settings,
) (int, error) {
	bodies, err := libraryBodies(text)
	if err != nil || len(bodies) == 0 {
		return 0, err
	}

	err = checkLoad(text)
	if err != nil {
		return 0, err
	}

	for _, body := range bodies {
		err = checkCrate(folder, body, crates)
		if err == nil {
			err = checkLayout(folder, body, signed)
		}

		if err != nil {
			return 0, err
		}
	}

	return len(bodies), nil
}

func checkCrate(folder string, body []string, crates map[string]settings) error {
	want := settings{keyPath: folder, keyDeps: []any{}}
	name := ""

	for _, argument := range body {
		set, err := argumentValue(argument)
		if err != nil {
			return err
		}

		if set.key == keyName {
			text, isText := set.value.(string)
			if !isText {
				return fault("a name is no text")
			}

			name = text

			continue
		}

		err = checkArgument(want, set.key, set.value, crates)
		if err != nil {
			return err
		}
	}

	if crates[name] == nil || !sameValue(want, crates[name]) {
		return fault("the crate %q is not what its library says", name)
	}

	return nil
}

type assignment struct {
	value any
	key   string
}

func argumentValue(argument string) (assignment, error) {
	none := assignment{key: "", value: nil}

	key, text, assigned := strings.Cut(argument, "=")
	if !assigned {
		return none, fault("a library has an argument without a name")
	}

	key = strings.TrimSpace(key)

	var value any

	err := json.Unmarshal([]byte(asJSON(text)), &value)
	if err != nil {
		return none, fault("the value of %s is not read", key)
	}

	return assignment{key: key, value: value}, nil
}

func checkArgument(want settings, key string, value any, crates map[string]settings) error {
	var err error

	switch key {
	case "visibility", "tags", keyRoot, keySources, dirSpecs, dirProofs:
	case keyCDeps, keyRustDeps:
		if value != nil {
			return fault("a library has %s", key)
		}
	case keyDeps, keyTestDeps:
		want[key], err = checkDeps(value, crates)
	case "axioms",
		"const_eval",
		"large",
		"proof_megabytes",
		"sliced",
		"threads",
		"unproved",
		"unproved_tests":
		want[key] = value
	default:
		return fault("a library sets %s", key)
	}

	return err
}

func checkDeps(value any, crates map[string]settings) ([]any, error) {
	labels, isList := value.([]any)
	if !isList {
		return nil, fault("deps is not a list")
	}

	out := []any{}

	for _, one := range labels {
		label, isText := one.(string)
		name := label[strings.LastIndexAny(label, "/:")+1:]

		inRelease := slices.Contains(
			strings.Fields("access alloc arena bump core global gpu heap os std"),
			name,
		)

		switch {
		case !isText:
			return nil, fault("a dep is not a text")
		case strings.HasPrefix(label, "@"):
			if !strings.HasPrefix(label, checkLabel) || !inRelease {
				return nil, fault("a library needs %s", label)
			}
		case crates[name] == nil:
			return nil, fault("%s is no crate of the package", label)
		default:
		}

		out = append(out, name)
	}

	return out, nil
}

func quoteEnd(code string, start int) int {
	quote := code[start : start+1]
	if strings.HasPrefix(code[start:], quote+quote+quote) {
		quote += quote + quote
	}

	for pos := start + len(quote); pos < len(code); pos++ {
		if code[pos] == '\\' {
			pos++
		} else if strings.HasPrefix(code[pos:], quote) {
			return pos + len(quote)
		}
	}

	return len(code)
}

func withoutComments(code string) string {
	var out []byte

	for pos := 0; pos < len(code); {
		switch code[pos] {
		case '#':
			for pos < len(code) && code[pos] != '\n' {
				pos++
			}
		case '"', '\'':
			end := quoteEnd(code, pos)
			out = append(out, code[pos:end]...)
			pos = end
		default:
			out = append(out, code[pos])
			pos++
		}
	}

	return string(out)
}

func libraryBodies(text string) ([][]string, error) {
	code := withoutComments(text)

	var out [][]string

	for pos := 0; pos < len(code); pos++ {
		switch {
		case code[pos] == '"' || code[pos] == '\'':
			pos = quoteEnd(code, pos) - 1
		case strings.HasPrefix(code[pos:], libraryRule):
			rest := strings.TrimLeft(code[pos+len(libraryRule):], " \t\r\n")
			if !strings.HasPrefix(rest, "(") {
				return nil, fault("rattle_library is not only called")
			}

			body, err := argumentsOf(rest)
			if err != nil {
				return nil, err
			}

			out = append(out, body)
			pos = len(code) - len(rest)
		default:
		}
	}

	return out, nil
}

func argumentsOf(code string) ([]string, error) {
	var out []string

	depth, start := 0, 1

	for pos := 0; pos < len(code); pos++ {
		switch code[pos] {
		case '"', '\'':
			pos = quoteEnd(code, pos) - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				if strings.TrimSpace(code[start:pos]) != "" {
					out = append(out, code[start:pos])
				}

				return out, nil
			}
		case ',':
			if depth == 1 {
				out = append(out, code[start:pos])
				start = pos + 1
			}
		default:
		}
	}

	return nil, fault("a call does not end")
}

func asJSON(code string) string {
	var out []byte

	text := strings.TrimSpace(code)

	for pos := 0; pos < len(text); pos++ {
		switch char := text[pos]; char {
		case '"', '\'':
			end := quoteEnd(text, pos)
			inner := strings.Trim(text[pos:end], string(char))

			quoted, err := json.Marshal(strings.ReplaceAll(inner, "\\"+string(char), string(char)))
			if err != nil {
				return ""
			}

			out = append(out, quoted...)
			pos = end - 1
		case ',':
			rest := strings.TrimLeft(text[pos+1:], " \t\r\n")
			if !strings.HasPrefix(rest, "]") {
				out = append(out, char)
			}
		default:
			out = append(out, char)
		}
	}

	return strings.NewReplacer("True", "true", "False", "false", "None", "null").
		Replace(string(out))
}
