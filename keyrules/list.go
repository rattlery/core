package keyrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/rattlery/core/hybrid"
)

const listFormat = 1

var ErrList = errors.New("the key list is not valid")

// List names the log entries that change one owner's keys. The field order is the canonical one.
type List struct { //nolint:govet // the field order is the contract
	Entries []int64 `json:"entries"`
	Format  int     `json:"format"`
	Owner   string  `json:"owner"`
	Size    int64   `json:"size"`
}

// SealList writes the served file: the list line and the hub's envelope over it.
func SealList(signer hybrid.Signer, owner string, entries []int64, size int64) ([]byte, error) {
	list := List{Entries: entries, Format: listFormat, Owner: owner, Size: size}

	err := list.valid()
	if err != nil {
		return nil, err
	}

	line, err := json.Marshal(list)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrList, err)
	}

	envelope, err := hybrid.Seal(signer, hybrid.ContextKeyList, line)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrList, err)
	}

	return slices.Concat(line, []byte("\n"), envelope, []byte("\n")), nil
}

// OpenList checks the hub's signature, the form and the owner of a served file.
func OpenList(data []byte, hub hybrid.PublicKey, owner string) (List, error) {
	var list List

	line, envelope, found := bytes.Cut(data, []byte("\n"))
	if !found {
		return list, fmt.Errorf("%w: no signature", ErrList)
	}

	keys := func(id string) (hybrid.PublicKey, bool) { return hub, id == hub.ID() }

	_, err := hybrid.Open(keys, hybrid.ContextKeyList, line, bytes.TrimSpace(envelope))
	if err != nil {
		return list, fmt.Errorf("%w: %w", ErrList, err)
	}

	err = json.Unmarshal(line, &list)
	if err != nil {
		return List{}, fmt.Errorf("%w: %w", ErrList, err)
	}

	again, err := json.Marshal(list)
	if err != nil || !bytes.Equal(again, line) || list.Owner != owner {
		return List{}, fmt.Errorf("%w: not the list of %s in canonical form", ErrList, owner)
	}

	return list, list.valid()
}

// Below says whether every number is under the size of a checkpoint.
func (l List) Below(checkpoint int64) bool {
	return len(l.Entries) > 0 && l.Entries[len(l.Entries)-1] < checkpoint
}

// Holds says whether every saved number is still there. A list that lacks one is older or wrong.
func (l List) Holds(saved []int64) bool {
	return !slices.ContainsFunc(saved, func(index int64) bool {
		_, found := slices.BinarySearch(l.Entries, index)

		return !found
	})
}

func (l List) valid() error {
	rising := len(l.Entries) > 0 && l.Entries[0] >= 0

	for i := 1; i < len(l.Entries); i++ {
		rising = rising && l.Entries[i] > l.Entries[i-1]
	}

	if l.Format != listFormat || l.Owner == "" || l.Size < 0 || !rising {
		return fmt.Errorf("%w: format, owner, size or entry numbers", ErrList)
	}

	return nil
}
