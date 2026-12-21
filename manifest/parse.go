package manifest

import (
	"errors"
	"slices"

	"github.com/rattlery/core/canon"
)

type textField struct {
	rule func(string) bool
	dst  *string
	key  string
}

func Parse(data []byte) (Manifest, Code) {
	val, err := canon.Parse(data, MaxManifest)
	if err != nil {
		return refused(canonCode(err))
	}

	if val.Kind != canon.Object {
		return refused(CodeNotObject)
	}

	code := header(val.Members)
	if code != "" {
		return refused(code)
	}

	var man Manifest

	members := val.Members
	text := func(key string, dst *string, rule func(string) bool, bad Code) func() Code {
		return func() Code { return readText(members, key, dst, rule, bad) }
	}
	stages := []func() Code{
		text("cache_key", &man.CacheKey, hashOK, CodeCacheKey),
		func() Code { return readDeps(members, &man) },
		text("description", &man.Description, descriptionOK, CodeDescription),
		func() Code { return readFiles(members, &man) },
		func() Code { return readKeywords(members, &man) },
		text("license", &man.License, licenceOK, CodeLicense),
		text(keyName, &man.Name, nameOK, CodeName),
		text("toolchain", &man.Toolchain, hashOK, CodeToolchain),
		text(keyVersion, &man.Version, ValidVersion, CodeVersion),
	}

	for _, stage := range stages {
		code = stage()
		if code != "" {
			return refused(code)
		}
	}

	if man.CacheKey != derive(&man) {
		return refused(CodeCacheKey)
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
		return CodeManifestSize
	}

	return CodeNotCanonical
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
		return CodeMissingField
	}

	if format.Kind != canon.Number || format.Number != 1 {
		return CodeFormat
	}

	top := []string{
		"cache_key",
		"deps",
		"description",
		"files",
		"format",
		"keywords",
		"license",
		keyName,
		"toolchain",
		keyVersion,
	}

	for _, mem := range members {
		if !slices.Contains(top, mem.Key) {
			return CodeUnknownField
		}
	}

	return ""
}

func readText(
	members []canon.Member,
	key string,
	dst *string,
	rule func(string) bool,
	bad Code,
) Code {
	val := lookup(members, key)
	if val == nil {
		return CodeMissingField
	}

	if val.Kind != canon.String || !rule(val.Text) {
		return bad
	}

	*dst = val.Text

	return ""
}

func readTexts(members []canon.Member, bad Code, fields ...textField) Code {
	for _, field := range fields {
		code := readText(members, field.key, field.dst, field.rule, bad)
		if code != "" {
			return code
		}
	}

	return ""
}

func entry(item *canon.Value, bad Code, keys ...string) Code {
	if item.Kind != canon.Object {
		return bad
	}

	for _, mem := range item.Members {
		if !slices.Contains(keys, mem.Key) {
			return CodeUnknownField
		}
	}

	return ""
}

func list(
	members []canon.Member,
	key string,
	count func(int) bool,
	bad Code,
) ([]canon.Value, Code) {
	val := lookup(members, key)
	if val == nil {
		return nil, CodeMissingField
	}

	if val.Kind != canon.Array || !count(len(val.Items)) {
		return nil, bad
	}

	return val.Items, ""
}

func readDep(item *canon.Value) (Dep, Code) {
	var dep Dep

	code := entry(item, CodeDeps, "manifest", keyName, keyVersion)
	if code != "" {
		return dep, code
	}

	code = readTexts(item.Members, CodeDeps, depFields(&dep)...)

	return dep, code
}

func depFields(dep *Dep) []textField {
	return []textField{
		{key: "manifest", dst: &dep.Manifest, rule: hashOK},
		{key: keyName, dst: &dep.Name, rule: nameOK},
		{key: keyVersion, dst: &dep.Version, rule: ValidVersion},
	}
}

func fileFields(file *File) []textField {
	return []textField{
		{key: "hash", dst: &file.Hash, rule: hashOK},
		{key: "role", dst: &file.Role, rule: roleOK},
	}
}

func readDeps(members []canon.Member, man *Manifest) Code {
	items, code := list(members, "deps", depsCountOK, CodeDeps)
	if code != "" {
		return code
	}

	self := ""
	if name := lookup(members, keyName); name != nil && name.Kind == canon.String {
		self = name.Text
	}

	deps := make([]Dep, 0, len(items))

	for i := range items {
		dep, code := readDep(&items[i])
		if code != "" {
			return code
		}

		if !depAfter(deps, dep, self) {
			return CodeDeps
		}

		deps = append(deps, dep)
	}

	man.Deps = deps

	return ""
}

func readFile(item *canon.Value) (File, Code) {
	var file File

	code := entry(item, CodeFiles, "hash", "role", "size")
	if code != "" {
		return file, code
	}

	code = readTexts(item.Members, CodeFiles, fileFields(&file)...)
	if code != "" {
		return file, code
	}

	size := lookup(item.Members, "size")
	if size == nil {
		return file, CodeMissingField
	}

	//nolint:gosec // canon bounds a number to 2^53
	file.Size = int64(size.Number)
	if size.Kind != canon.Number || !sizeOK(file.Size) {
		return file, CodeFiles
	}

	return file, ""
}

func readFiles(members []canon.Member, man *Manifest) Code {
	items, code := list(members, "files", filesCountOK, CodeFiles)
	if code != "" {
		return code
	}

	files := make([]File, 0, len(items))

	for i := range items {
		file, code := readFile(&items[i])
		if code != "" {
			return code
		}

		if !fileAfter(files, file) {
			return CodeFiles
		}

		files = append(files, file)
	}

	if !sourceLast(files) {
		return CodeFiles
	}

	man.Files = files

	return ""
}

func readKeywords(members []canon.Member, man *Manifest) Code {
	val := lookup(members, "keywords")
	if val == nil {
		return ""
	}

	if val.Kind != canon.Array {
		return CodeKeywords
	}

	words := make([]string, 0, len(val.Items))

	for _, item := range val.Items {
		if item.Kind != canon.String {
			return CodeKeywords
		}

		words = append(words, item.Text)
	}

	if !keywordsOK(words) || len(words) == 0 {
		return CodeKeywords
	}

	man.Keywords = words

	return ""
}
