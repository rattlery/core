package cargolist

import (
	"regexp"
	"slices"
	"strings"
)

const (
	ownPrefix = "github.com/rattlery/"
	ownShort  = "rattlery__"
)

var shortNames = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,63}$`)

// The names that the RFC of the index reserves.
const reserved = "access\nalloc\nantt\ncargo\ncore\nglobal\nheap\nos\nrattle\nstd\n"

func ShortName(full string) (string, error) {
	parts := strings.Split(full, "/")
	if len(parts) < 3 { //nolint:mnd // host, account and name
		return "", hold(RowName, "the address has no account")
	}

	short := parts[1] + "__" + parts[len(parts)-1]
	if !shortNames.MatchString(short) || slices.Contains(strings.Fields(reserved), short) {
		return "", hold(RowName, short+" is not a legal name")
	}

	if strings.HasPrefix(fold(short), fold(ownShort)) && !own(full) {
		return "", hold(RowTakenName, short+" is a name of "+ownPrefix)
	}

	return short, nil
}

func fold(short string) string {
	return strings.NewReplacer("-", "_", "0", "o", "1", "l").
		Replace(strings.ReplaceAll(short, "rn", "m"))
}

type holder struct{ short, full string }

type names map[string]holder

func (n names) claim(short, full string) {
	if _, taken := n[fold(short)]; !taken {
		n[fold(short)] = holder{short: short, full: full}
	}
}

func (n names) check(short, full string) error {
	if first := n[fold(short)]; first != (holder{short: short, full: full}) {
		return hold(RowTakenName, first.short+" is held by "+first.full)
	}

	return nil
}
