package ledger

import (
	"slices"
	"strings"

	"github.com/rattlery/core/manifest"
)

type blockRow struct {
	file  string
	hash  string
	from  int64
	until int64
}

type Hub struct {
	roles    Roles
	chains   map[string]*Chain
	reserved map[string]bool
	skeleton map[string]bool
	owners   map[string][]string
	byFile   map[string][]*blockRow
	byEntry  map[string][]*blockRow
}

type hubBlocks struct{ hub *Hub }

func (b hubBlocks) Blocked(file string, index int64) bool {
	return b.hub.blocked(file, index)
}

func NewHub(roles Roles, reserved []string) *Hub {
	hub := &Hub{
		roles: roles, chains: map[string]*Chain{}, reserved: map[string]bool{},
		skeleton: map[string]bool{}, owners: map[string][]string{},
		byFile: map[string][]*blockRow{}, byEntry: map[string][]*blockRow{},
	}

	for _, name := range reserved {
		hub.reserved[name] = true
		hub.skeleton[manifest.Skeleton(name)] = true
	}

	return hub
}

func (h *Hub) Chain(name string) *Chain {
	return h.chains[name]
}

//nolint:gocritic // the contract passes it by value
func (h *Hub) Check(fct Fact, claim Claim) string {
	if code := h.admit(&fct, &claim); code != "" {
		return code
	}

	name := fct.Entry.Chain()
	if name == "" {
		return codeBadTarget
	}

	chain := h.chains[name]
	if chain == nil {
		if fct.Entry.Kind() != kindOwner && !strings.HasPrefix(name, productPrefix) {
			return codeNoRight
		}

		chain = h.fresh(name)
	}

	return chain.Check(fct)
}

//nolint:gocritic // the contract passes it by value
func (h *Hub) Apply(fct Fact, claim Claim) string {
	if code := h.admit(&fct, &claim); code != "" {
		return code
	}

	return h.replay(&fct)
}

func (h *Hub) blocked(file string, index int64) bool {
	for _, row := range h.byFile[file] {
		if index > row.from && (row.until == 0 || index < row.until) {
			return true
		}
	}

	return false
}

func (h *Hub) fresh(name string) *Chain {
	return newChain(name, h.roles, hubBlocks{hub: h})
}

func (h *Hub) admit(fct *Fact, claim *Claim) string {
	entry := &fct.Entry

	if tag, ok := strings.CutPrefix(entry.By(), loginPrefix); ok && tag != claim.Tag {
		return codeNoRight
	}

	if entry.Kind() != kindOwner {
		return ""
	}

	owner := entry.Text(fieldOwner)
	operator := strings.HasPrefix(entry.By(), operatorTag)
	live, released := h.standing(owner, claim.Now)

	if operator {
		if live {
			return codeNameTaken
		}

		return ""
	}

	if h.reserved[owner] || h.skeleton[manifest.Skeleton(owner)] || live ||
		h.liveSkeleton(owner, claim.Now) {
		return codeNameTaken
	}

	return reclaim(owner, released, claim)
}

func reclaim(owner string, released *Chain, claim *Claim) string {
	if released == nil {
		return ""
	}

	for _, lapse := range released.Lapses(claim.Now) {
		if lapse.Tag == claim.Tag {
			return codeNoRight
		}
	}

	lapses := released.Lapses(claim.Now)
	if len(lapses) == 0 {
		return ""
	}

	last := lapses[len(lapses)-1]
	if claim.Now < last.At+reclaimWait && asciiLower(claim.Login) != asciiLower(owner) {
		return codeNoRight
	}

	return ""
}

func asciiLower(text string) string {
	out := []byte(text)

	for pos, char := range out {
		if char >= 'A' && char <= 'Z' {
			out[pos] = char + 'a' - 'A'
		}
	}

	return string(out)
}

func (h *Hub) standing(owner string, now int64) (bool, *Chain) {
	chain := h.chains[ownerPrefix+owner]
	if chain == nil {
		return false, nil
	}

	sm := chain.simulate(now)
	if !sm.snap.hasOwner {
		return false, nil
	}

	if chain.released(sm.snap, now) {
		return false, chain
	}

	return true, chain
}

func (h *Hub) liveSkeleton(owner string, now int64) bool {
	for _, other := range h.owners[manifest.Skeleton(owner)] {
		if other == owner {
			continue
		}

		if live, _ := h.standing(other, now); live {
			return true
		}
	}

	return false
}

func (h *Hub) replay(fct *Fact) string {
	name := fct.Entry.Chain()
	if name == "" {
		return codeBadTarget
	}

	chain := h.chains[name]
	created := chain == nil

	if created {
		if fct.Entry.Kind() != kindOwner && !strings.HasPrefix(name, productPrefix) {
			return codeNoRight
		}

		chain = h.fresh(name)
	}

	code := chain.Apply(*fct)

	if created && code != "" {
		return code
	}

	if created {
		h.chains[name] = chain

		if owner, ok := strings.CutPrefix(name, ownerPrefix); ok {
			skeleton := manifest.Skeleton(owner)
			h.owners[skeleton] = append(h.owners[skeleton], owner)
		}
	}

	if code == "" {
		h.quarantined(fct)
	}

	return code
}

func (h *Hub) quarantined(fct *Fact) {
	switch fct.Entry.Kind() {
	case kindQuarantine:
		hash := fct.Entry.Hash()

		for _, file := range fct.Entry.List(fieldBlocks) {
			row := &blockRow{file: file, hash: hash, from: fct.Index, until: 0}
			h.byFile[file] = append(h.byFile[file], row)
			h.byEntry[hash] = append(h.byEntry[hash], row)
		}
	case kindCancel:
		if fct.Entry.Text(fieldOf) != kindQuarantine {
			return
		}

		for _, row := range h.byEntry[fct.Entry.Text(fieldTarget)] {
			if row.until == 0 {
				row.until = fct.Index
			}
		}
	default:
	}
}

func (h *Hub) names() []string {
	out := make([]string, 0, len(h.chains))
	for name := range h.chains {
		out = append(out, name)
	}

	slices.Sort(out)

	return out
}
