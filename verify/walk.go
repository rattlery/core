package verify

import (
	"slices"
)

type ref struct{ name, version, manifest string }

type node struct {
	deps    []ref
	bytes   int64
	entries int64
}

type loader func(dep ref) (string, node, error)

func (l Limits) effective() Limits {
	pick := func(value, bound int64) int64 {
		if value > 0 && value < bound {
			return value
		}

		return bound
	}

	return Limits{
		Packages: int(pick(int64(l.Packages), MaxTreePackages)),
		Depth:    int(pick(int64(l.Depth), MaxTreeDepth)),
		Bytes:    pick(l.Bytes, MaxTreeBytes),
		Entries:  pick(l.Entries, MaxTreeEntries),
	}
}

func limitHit(detail string) error { return fail(CodeTreeLimit, detail) }

//nolint:cyclop // one ordered judgement
func traverse(root ref, load loader, lim Limits) ([]string, error) {
	lim = lim.effective()

	graph := map[string][]string{}
	order := []string{}
	queue := []ref{root}
	rootID := ""

	var sumBytes, sumEntries int64

	for len(queue) > 0 {
		dep := queue[0]
		queue = queue[1:]

		key, item, err := load(dep)
		if err != nil {
			return nil, err
		}

		if rootID == "" {
			rootID = key
		}

		if _, seen := graph[key]; seen {
			continue
		}

		sumBytes += item.bytes
		sumEntries += item.entries

		if len(order)+1 > lim.Packages || sumBytes > lim.Bytes || sumEntries > lim.Entries {
			return nil, limitHit("size")
		}

		order = append(order, key)
		graph[key] = nil

		for _, next := range item.deps {
			graph[key] = append(graph[key], next.manifest)
			queue = append(queue, next)
		}
	}

	depth, ok := longest(graph, rootID)
	if !ok || depth > lim.Depth {
		return nil, limitHit("depth")
	}

	return order, nil
}

func longest(graph map[string][]string, root string) (int, bool) {
	const (
		open = 1
		done = 2
	)

	state := map[string]int{}
	best := map[string]int{}
	stack := []string{root}
	next := map[string]int{}

	state[root] = open

	for len(stack) > 0 {
		top := stack[len(stack)-1]
		kids := graph[top]

		if next[top] < len(kids) {
			kid := kids[next[top]]
			next[top]++

			switch state[kid] {
			case open:
				return 0, false
			case done:
			default:
				state[kid] = open
				stack = append(stack, kid)
			}

			continue
		}

		deepest := 0
		for _, kid := range kids {
			deepest = max(deepest, best[kid])
		}

		best[top] = deepest + 1
		state[top] = done
		stack = stack[:len(stack)-1]
	}

	return best[root], true
}

func UseCacheLine(owner string, proved, keyMatch bool) bool {
	return (owner == "own" || owner == "trusted") && proved && keyMatch
}

func KeepCacheLines(candidates []int64) []int64 {
	out := slices.Clone(candidates)
	slices.Sort(out)

	if len(out) > MaxCacheLines {
		out = out[:MaxCacheLines]
	}

	return out
}
