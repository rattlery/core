package manifest

import "github.com/rattlery/core/canon"

func node(
	kind canon.Kind,
	text string,
	number uint64,
	items []canon.Value,
	members []canon.Member,
) canon.Value {
	return canon.Value{
		Kind:    kind,
		Members: members,
		Items:   items,
		Text:    text,
		Flag:    false,
		Number:  number,
	}
}

func str(text string) canon.Value {
	return node(canon.String, text, 0, nil, nil)
}

func num(n int64) canon.Value {
	//nolint:gosec // the rules bounded the number
	return node(canon.Number, "", uint64(n), nil, nil)
}

func object(members ...canon.Member) canon.Value {
	return node(canon.Object, "", 0, nil, members)
}

func array(items []canon.Value) canon.Value {
	return node(canon.Array, "", 0, items, nil)
}

func write(man *Manifest) ([]byte, Code) {
	deps := make([]canon.Value, 0, len(man.Deps))
	for _, dep := range man.Deps {
		deps = append(deps, object(
			canon.Member{Key: "manifest", Value: str(dep.Manifest)},
			canon.Member{Key: keyName, Value: str(dep.Name)},
			canon.Member{Key: keyVersion, Value: str(dep.Version)},
		))
	}

	files := make([]canon.Value, 0, len(man.Files))
	for _, file := range man.Files {
		files = append(files, object(
			canon.Member{Key: "hash", Value: str(file.Hash)},
			canon.Member{Key: "role", Value: str(file.Role)},
			canon.Member{Key: "size", Value: num(file.Size)},
		))
	}

	out, err := canon.Encode(object(
		canon.Member{Key: "cache_key", Value: str(man.CacheKey)},
		canon.Member{Key: "deps", Value: array(deps)},
		canon.Member{Key: "description", Value: str(man.Description)},
		canon.Member{Key: "files", Value: array(files)},
		canon.Member{Key: "format", Value: num(1)},
		canon.Member{Key: "license", Value: str(man.License)},
		canon.Member{Key: keyName, Value: str(man.Name)},
		canon.Member{Key: "toolchain", Value: str(man.Toolchain)},
		canon.Member{Key: keyVersion, Value: str(man.Version)},
	), maxManifest)
	if err != nil {
		return nil, canonCode(err)
	}

	return out, ""
}

//nolint:gocritic // the signature is the contract
func Encode(man Manifest) ([]byte, error) {
	out, code := check(&man)
	if code != "" {
		return nil, code
	}

	return out, nil
}
