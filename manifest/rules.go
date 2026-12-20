package manifest

import "strings"

func depText(i int, text string) bool {
	switch i {
	case 0:
		return hashOK(text)
	case 1:
		return nameOK(text)
	}

	return versionOK(text)
}

func fileText(i int, text string) bool {
	if i == 0 {
		return hashOK(text)
	}

	return text == "output" || text == "proof" || text == roleSource
}

func sizeOK(size int64) bool {
	return size >= 1 && size <= maxFile
}

func depAfter(before []Dep, dep Dep, self string) bool {
	return dep.Name != self && (len(before) == 0 || dep.Name > before[len(before)-1].Name)
}

func fileAfter(before []File, file File) bool {
	return len(before) == 0 || file.Role > before[len(before)-1].Role
}

func depsOK(deps []Dep, self string) bool {
	if len(deps) > maxDeps {
		return false
	}

	for i, dep := range deps {
		if !depText(0, dep.Manifest) || !depText(1, dep.Name) ||
			!depText(versionIndex, dep.Version) ||
			!depAfter(deps[:i], dep, self) {
			return false
		}
	}

	return true
}

func filesOK(files []File) bool {
	if len(files) < 1 || len(files) > maxFiles {
		return false
	}

	for i, file := range files {
		if !fileText(0, file.Hash) || !fileText(1, file.Role) || !sizeOK(file.Size) ||
			!fileAfter(files[:i], file) {
			return false
		}
	}

	return files[len(files)-1].Role == roleSource
}

func rules(man *Manifest) Code {
	switch {
	case !depsOK(man.Deps, man.Name):
		return codeDeps
	case !descriptionOK(man.Description):
		return codeDescription
	case !filesOK(man.Files):
		return codeFiles
	case !licenceOK(man.License):
		return codeLicense
	case !nameOK(man.Name):
		return codeName
	case !hashOK(man.Toolchain):
		return codeToolchain
	case !versionOK(man.Version):
		return codeVersion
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

//nolint:gocritic // the signature is the contract
func Validate(man Manifest) Code {
	if !hashOK(man.CacheKey) {
		return codeCacheKey
	}

	code := rules(&man)
	if code != "" {
		return code
	}

	if man.CacheKey != derive(&man) {
		return codeCacheKey
	}

	return ""
}

//nolint:gocritic // the signature is the contract
func CacheKey(man Manifest) (string, Code) {
	code := rules(&man)
	if code != "" {
		return "", code
	}

	return derive(&man), ""
}
