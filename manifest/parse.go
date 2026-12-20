package manifest

import (
	"errors"
	"slices"

	"github.com/rattlery/core/canon"
)

type step struct {
	read func(val *canon.Value, self string, man *Manifest) Code
	key  string
}

func Parse(data []byte) (Manifest, Code) {
	val, err := canon.Parse(data, maxManifest)
	if err != nil {
		return refused(canonCode(err))
	}

	if val.Kind != canon.Object {
		return refused(codeNotObject)
	}

	code := header(val.Members)
	if code != "" {
		return refused(code)
	}

	var man Manifest

	self := ""
	if name := lookup(val.Members, keyName); name != nil && name.Kind == canon.String {
		self = name.Text
	}

	for _, stage := range steps() {
		field := lookup(val.Members, stage.key)
		if field == nil {
			return refused(codeMissing)
		}

		code = stage.read(field, self, &man)
		if code != "" {
			return refused(code)
		}
	}

	if man.CacheKey != derive(&man) {
		return refused(codeCacheKey)
	}

	return man, ""
}

func refused(code Code) (Manifest, Code) {
	var none Manifest

	return none, code
}

func canonCode(err error) Code {
	var fault *canon.Error
	if errors.As(err, &fault) && fault.Code == "TOO_LARGE" {
		return codeSize
	}

	return codeNotCanon
}

func lookup(members []canon.Member, key string) *canon.Value {
	for i := range members {
		if members[i].Key == key {
			return &members[i].Value
		}
	}

	return nil
}

func header(members []canon.Member) Code {
	format := lookup(members, "format")
	if format == nil {
		return codeMissing
	}

	if format.Kind != canon.Number || format.Number != 1 {
		return codeFormat
	}

	for _, mem := range members {
		if !known(
			mem.Key,
			"cache_key",
			"deps",
			"description",
			"files",
			"format",
			"license",
			keyName,
			"toolchain",
			keyVersion,
		) {
			return codeUnknown
		}
	}

	return ""
}

func known(key string, keys ...string) bool {
	return slices.Contains(keys, key)
}

func textStep(key string, field func(*Manifest) *string, rule func(string) bool, bad Code) step {
	return step{key: key, read: func(val *canon.Value, _ string, man *Manifest) Code {
		if val.Kind != canon.String || !rule(val.Text) {
			return bad
		}

		*field(man) = val.Text

		return ""
	}}
}

func steps() []step {
	return []step{
		textStep(
			"cache_key",
			func(man *Manifest) *string { return &man.CacheKey },
			hashOK,
			codeCacheKey,
		),
		{key: "deps", read: readDeps},
		textStep(
			"description",
			func(man *Manifest) *string { return &man.Description },
			descriptionOK,
			codeDescription,
		),
		{key: "files", read: readFiles},
		textStep(
			"license",
			func(man *Manifest) *string { return &man.License },
			licenceOK,
			codeLicense,
		),
		textStep(keyName, func(man *Manifest) *string { return &man.Name }, nameOK, codeName),
		textStep(
			"toolchain",
			func(man *Manifest) *string { return &man.Toolchain },
			hashOK,
			codeToolchain,
		),
		textStep(
			keyVersion,
			func(man *Manifest) *string { return &man.Version },
			versionOK,
			codeVersion,
		),
	}
}

func readItem(
	item *canon.Value,
	keys []string,
	rule func(int, *canon.Value) bool,
	bad Code,
) ([]*canon.Value, Code) {
	if item.Kind != canon.Object {
		return nil, bad
	}

	for _, mem := range item.Members {
		if !known(mem.Key, keys...) {
			return nil, codeUnknown
		}
	}

	got := make([]*canon.Value, 0, len(keys))

	for idx, key := range keys {
		val := lookup(item.Members, key)
		if val == nil {
			return nil, codeMissing
		}

		if !rule(idx, val) {
			return nil, bad
		}

		got = append(got, val)
	}

	return got, ""
}

func readDeps(val *canon.Value, self string, man *Manifest) Code {
	if val.Kind != canon.Array || len(val.Items) > maxDeps {
		return codeDeps
	}

	deps := make([]Dep, 0, len(val.Items))

	for i := range val.Items {
		got, code := readItem(
			&val.Items[i],
			[]string{"manifest", keyName, keyVersion},
			depRule,
			codeDeps,
		)
		if code != "" {
			return code
		}

		dep := Dep{Manifest: got[0].Text, Name: got[1].Text, Version: got[2].Text}
		if !depAfter(deps, dep, self) {
			return codeDeps
		}

		deps = append(deps, dep)
	}

	man.Deps = deps

	return ""
}

func depRule(i int, val *canon.Value) bool {
	return val.Kind == canon.String && depText(i, val.Text)
}

func fileRule(i int, val *canon.Value) bool {
	if i == sizeIndex {
		return val.Kind == canon.Number && val.Number >= 1 && val.Number <= maxFile
	}

	return val.Kind == canon.String && fileText(i, val.Text)
}

func readFiles(val *canon.Value, _ string, man *Manifest) Code {
	if val.Kind != canon.Array || len(val.Items) < 1 || len(val.Items) > maxFiles {
		return codeFiles
	}

	files := make([]File, 0, len(val.Items))

	for i := range val.Items {
		got, code := readItem(&val.Items[i], []string{"hash", "role", "size"}, fileRule, codeFiles)
		if code != "" {
			return code
		}

		//nolint:gosec // fileRule bounded the number
		file := File{Hash: got[0].Text, Role: got[1].Text, Size: int64(got[sizeIndex].Number)}
		if !fileAfter(files, file) {
			return codeFiles
		}

		files = append(files, file)
	}

	if files[len(files)-1].Role != roleSource {
		return codeFiles
	}

	man.Files = files

	return ""
}
