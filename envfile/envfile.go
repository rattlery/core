// Package envfile reads the environment file of a package, as spec/envfile.md says.
package envfile

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	Path    = ".devcontainer/rtly/devcontainer.json"
	MaxSize = 64 << 10
)

// Reason says why there is no passed test run, in the words the hub and rtly show.
type Reason string

const (
	ReasonUnreadable       Reason = "file_unreadable"
	ReasonUnsupported      Reason = "unsupported"
	ReasonImageUnavailable Reason = "image_unavailable"
)

type File struct {
	Env map[string]string
	// Image is the full reference, such as docker.io/library/postgres:17.
	Image string
	Steps []Step
	// KeepCommand is overrideCommand false: the image's own program starts.
	KeepCommand bool
}

type Step struct {
	// Key is the member of the file, Name the member of an object in it.
	Key, Name string
	Argv      []string
}

const (
	keyImage    = "image"
	keyEnv      = "containerEnv"
	keyOverride = "overrideCommand"
	variable    = "${"
	byteOrder   = "\xef\xbb\xbf"
)

var reference = regexp.MustCompile(`^(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?` +
	`(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]+)?)/)?` +
	`[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*` +
	`(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$`)

// stepKeys are in the order they run.
func stepKeys() []string {
	return []string{
		"onCreateCommand",
		"updateContentCommand",
		"postCreateCommand",
		"postStartCommand",
	}
}

// Parse gives the environment and the names of the members it ignores, or the reason it cannot.
func Parse(data []byte) (File, []string, Reason) {
	var none File

	members, ok := object(data)
	if !ok {
		return none, nil, ReasonUnreadable
	}

	ignored, supported := ignoredKeys(members)
	if !supported {
		return none, nil, ReasonUnsupported
	}

	file, reason := read(members)
	if reason != "" {
		return none, nil, reason
	}

	return file, ignored, ""
}

func ignoredKeys(members map[string]json.RawMessage) ([]string, bool) {
	var ignored []string

	for _, key := range slices.Sorted(maps.Keys(members)) {
		switch key {
		case "build", "dockerFile", "dockerComposeFile", "features":
			return nil, false
		case keyImage, keyEnv, keyOverride:
		default:
			if !slices.Contains(stepKeys(), key) {
				ignored = append(ignored, printable(key))
			}
		}
	}

	return ignored, true
}

// printable quotes a name of the file that would not show as it is, since names are printed.
func printable(name string) string {
	if strings.ContainsFunc(name, func(char rune) bool { return !strconv.IsPrint(char) }) {
		name = strconv.Quote(name)
	}

	// GitHub reads this command anywhere in a line.
	return strings.ReplaceAll(name, "##[", "## [")
}

func object(data []byte) (map[string]json.RawMessage, bool) {
	data = bytes.TrimPrefix(data, []byte(byteOrder))
	if len(data) > MaxSize || !utf8.Valid(data) {
		return nil, false
	}

	plain, ok := standard(data)
	if !ok {
		return nil, false
	}

	var members map[string]json.RawMessage

	err := json.Unmarshal(plain, &members)

	return members, err == nil && members != nil
}

func read(members map[string]json.RawMessage) (File, Reason) {
	file := File{Image: "", Env: nil, KeepCommand: false, Steps: nil}
	override := true

	if !value(members, keyImage, &file.Image) ||
		!value(members, keyOverride, &override) || file.Image == "" {
		return file, ReasonUnreadable
	}

	file.KeepCommand = !override

	var reason Reason

	file.Env, reason = envOf(members)
	if reason != "" {
		return file, reason
	}

	for _, key := range stepKeys() {
		steps, ok := stepsOf(key, members[key])
		if !ok {
			return file, ReasonUnreadable
		}

		file.Steps = append(file.Steps, steps...)
	}

	if strings.Contains(file.Image, variable) {
		return file, ReasonUnsupported
	}

	full, ok := fullImage(file.Image)
	if !ok {
		return file, ReasonImageUnavailable
	}

	file.Image = full

	return file, ""
}

func envOf(members map[string]json.RawMessage) (map[string]string, Reason) {
	var env map[string]*string

	if !value(members, keyEnv, &env) {
		return nil, ReasonUnreadable
	}

	out, whole := stringsOf(env)
	if !whole {
		return out, ReasonUnreadable
	}

	return out, checkEnv(out)
}

// stringsOf refuses a null among the values.
func stringsOf(members map[string]*string) (map[string]string, bool) {
	if members == nil {
		return nil, true
	}

	out := make(map[string]string, len(members))

	for name, val := range members {
		if val == nil {
			return nil, false
		}

		out[name] = *val
	}

	return out, true
}

func checkEnv(env map[string]string) Reason {
	for name, val := range env {
		if name == "" || strings.ContainsAny(name, "=*\x00") || strings.ContainsRune(val, 0) {
			return ReasonUnreadable
		}

		if strings.Contains(name, variable) || strings.Contains(val, variable) {
			return ReasonUnsupported
		}
	}

	return ""
}

// value leaves into as it is when the member is absent or null.
func value(members map[string]json.RawMessage, key string, into any) bool {
	raw, ok := members[key]

	return !ok || json.Unmarshal(raw, into) == nil
}

func stepsOf(key string, raw json.RawMessage) ([]Step, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}

	if raw[0] != '{' {
		argv, ok := argvOf(raw)

		return []Step{{Key: key, Name: "", Argv: argv}}, ok
	}

	var named map[string]json.RawMessage

	if json.Unmarshal(raw, &named) != nil {
		return nil, false
	}

	steps := make([]Step, 0, len(named))

	for _, name := range slices.Sorted(maps.Keys(named)) {
		argv, ok := argvOf(named[name])
		if !ok {
			return nil, false
		}

		steps = append(steps, Step{Key: key, Name: printable(name), Argv: argv})
	}

	return steps, true
}

func argvOf(raw json.RawMessage) ([]string, bool) {
	var (
		line string
		list []*string
	)

	if len(raw) > 0 && raw[0] == '"' {
		ok := json.Unmarshal(raw, &line) == nil && !strings.ContainsRune(line, 0)

		return []string{"/bin/sh", "-c", line}, ok
	}

	if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		return nil, false
	}

	argv := make([]string, len(list))

	for place, word := range list {
		if word == nil || strings.ContainsRune(*word, 0) {
			return nil, false
		}

		argv[place] = *word
	}

	return argv, argv[0] != ""
}

// fullImage resolves a short name as Docker does. It also keeps a reference from being read as
// a flag or as another transport of Podman's.
func fullImage(name string) (string, bool) {
	if !reference.MatchString(name) {
		return "", false
	}

	domain, rest, many := strings.Cut(name, "/")

	switch {
	case !many:
		name = "docker.io/library/" + name
	case !strings.ContainsAny(domain, ".:") && domain != "localhost":
		if domain != strings.ToLower(domain) {
			return "", false
		}

		name = "docker.io/" + domain + "/" + rest
	default:
	}

	last := name[strings.LastIndexByte(name, '/')+1:]
	if !strings.ContainsAny(last, ":@") {
		name += ":latest"
	}

	return name, true
}
