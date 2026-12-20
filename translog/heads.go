package translog

import (
	"crypto/sha256"
	"iter"
	"slices"
	"strconv"
	"strings"

	"github.com/rattlery/core/manifest"
)

const nodeChildren = 256

type headItem struct {
	name   string
	hash   string
	length int64
	digest [sha256.Size]byte
}

func emptyBucketHash() string { return manifest.Hash(nil) }

func nodeFile(hashes []string) []byte {
	return []byte(strings.Join(hashes, "\n") + "\n")
}

func emptyNodeHash() string {
	hashes := make([]string, nodeChildren)
	for index := range hashes {
		hashes[index] = emptyBucketHash()
	}

	return manifest.Hash(nodeFile(hashes))
}

func headsTree(items []headItem, depth int, emit func(hash string, data []byte)) string {
	if len(items) == 0 && depth > 0 {
		if depth == 1 {
			return emptyNodeHash()
		}

		return emptyBucketHash()
	}

	var data []byte

	if depth >= 2 && len(items) <= maxBucket {
		slices.SortFunc(
			items,
			func(left, right headItem) int { return strings.Compare(left.name, right.name) },
		)

		lines := make([]string, 0, len(items))

		for _, item := range items {
			lines = append(
				lines,
				item.name+" "+strconv.FormatInt(item.length, 10)+" "+item.hash+"\n",
			)
		}

		data = []byte(strings.Join(lines, ""))
	} else {
		groups := make([][]headItem, nodeChildren)
		for _, item := range items {
			groups[item.digest[depth]] = append(groups[item.digest[depth]], item)
		}

		hashes := make([]string, nodeChildren)
		for index := range hashes {
			hashes[index] = headsTree(groups[index], depth+1, emit)
		}

		data = nodeFile(hashes)
	}

	hash := manifest.Hash(data)
	if emit != nil {
		emit(hash, data)
	}

	return hash
}

func headItems(heads iter.Seq2[string, Head]) []headItem {
	var items []headItem

	for name, head := range heads {
		items = append(items, headItem{
			name: name, hash: head.Hash, length: head.Length, digest: sha256.Sum256([]byte(name)),
		})
	}

	return items
}

func HeadsRoot(heads iter.Seq2[string, Head]) string {
	return headsTree(headItems(heads), 0, nil)
}

//nolint:gocritic // the results are positional by contract
func headsFiles(heads iter.Seq2[string, Head]) (string, map[string][]byte) {
	files := map[string][]byte{}
	root := headsTree(headItems(heads), 0, func(hash string, data []byte) { files[hash] = data })

	return root, files
}
