package manifest

import (
	"errors"
	"fmt"

	"github.com/rattlery/core/canon"
)

func value(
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
	return value(canon.String, text, 0, nil, nil)
}

func num(n uint64) canon.Value {
	return value(canon.Number, "", n, nil, nil)
}

func object(pairs ...canon.Member) canon.Value {
	return value(canon.Object, "", 0, nil, pairs)
}

func array(items []canon.Value) canon.Value {
	return value(canon.Array, "", 0, items, nil)
}

//nolint:gocritic // the signature is the contract
func Encode(man Manifest) ([]byte, error) {
	code := Validate(man)
	if code != "" {
		return nil, code
	}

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
		//nolint:gosec // Validate bounded the size
		size := uint64(file.Size)

		files = append(files, object(
			canon.Member{Key: "hash", Value: str(file.Hash)},
			canon.Member{Key: "role", Value: str(file.Role)},
			canon.Member{Key: "size", Value: num(size)},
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
		var fault *canon.Error
		if errors.As(err, &fault) && fault.Code == "TOO_LARGE" {
			return nil, Code(codeSize)
		}

		return nil, fmt.Errorf("manifest: %w", err)
	}

	return out, nil
}
