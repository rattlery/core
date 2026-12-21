package manifest

import (
	"slices"
	"strings"
)

func roleOK(role string) bool {
	return role == "output" || role == "proof" || role == roleSource
}

func sizeOK(size int64) bool {
	return size >= 1 && size <= maxFile
}

func depsCountOK(count int) bool {
	return count <= maxDeps
}

func filesCountOK(count int) bool {
	return count >= 1 && count <= maxFiles
}

func sourceLast(files []File) bool {
	return files[len(files)-1].Role == roleSource
}

func fieldsOK(fields []textField) bool {
	for _, field := range fields {
		if !field.rule(*field.dst) {
			return false
		}
	}

	return true
}

func depOK(dep Dep) bool {
	return fieldsOK(depFields(&dep))
}

func fileOK(file File) bool {
	return fieldsOK(fileFields(&file)) && sizeOK(file.Size)
}

func depAfter(before []Dep, dep Dep, self string) bool {
	return dep.Name != self && (len(before) == 0 || dep.Name > before[len(before)-1].Name)
}

func fileAfter(before []File, file File) bool {
	return len(before) == 0 || file.Role > before[len(before)-1].Role
}

func depsOK(deps []Dep, self string) bool {
	if !depsCountOK(len(deps)) {
		return false
	}

	for i, dep := range deps {
		if !depOK(dep) || !depAfter(deps[:i], dep, self) {
			return false
		}
	}

	return true
}

func filesOK(files []File) bool {
	if !filesCountOK(len(files)) {
		return false
	}

	for i, file := range files {
		if !fileOK(file) || !fileAfter(files[:i], file) {
			return false
		}
	}

	return sourceLast(files)
}

func keywordsOK(words []string) bool {
	if len(words) > maxKeywords {
		return false
	}

	for i, word := range words {
		if !keywordOK(word) || slices.Contains(words[:i], word) {
			return false
		}
	}

	return true
}

func rules(man *Manifest) Code {
	switch {
	case !depsOK(man.Deps, man.Name):
		return CodeDeps
	case !descriptionOK(man.Description):
		return CodeDescription
	case !filesOK(man.Files):
		return CodeFiles
	case !keywordsOK(man.Keywords):
		return CodeKeywords
	case !licenceOK(man.License):
		return CodeLicense
	case !nameOK(man.Name):
		return CodeName
	case !hashOK(man.Toolchain):
		return CodeToolchain
	case !ValidVersion(man.Version):
		return CodeVersion
	}

	return ""
}

func derive(man *Manifest) string {
	lines := []string{"rattlery-cache-v1", "toolchain=" + man.Toolchain}

	for _, file := range man.Files {
		if file.Role == roleSource {
			lines = append(lines, "source="+file.Hash)

			break
		}
	}

	for _, dep := range man.Deps {
		lines = append(lines, "dep="+dep.Name+" "+dep.Version+" "+dep.Manifest)
	}

	return Hash([]byte(strings.Join(lines, "\n") + "\n"))
}

func check(man *Manifest) ([]byte, Code) {
	if !hashOK(man.CacheKey) {
		return nil, CodeCacheKey
	}

	code := rules(man)
	if code != "" {
		return nil, code
	}

	if man.CacheKey != derive(man) {
		return nil, CodeCacheKey
	}

	return write(man)
}

//nolint:gocritic // the signature is the contract
func Validate(man Manifest) Code {
	_, code := check(&man)

	return code
}

//nolint:gocritic // the signature is the contract
func CacheKey(man Manifest) (string, Code) {
	code := rules(&man)
	if code != "" {
		return "", code
	}

	man.CacheKey = derive(&man)

	_, code = write(&man)
	if code != "" {
		return "", code
	}

	return man.CacheKey, ""
}
