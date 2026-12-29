package claims

const (
	maxKeptBuild  = 100_000
	maxKeptSource = 1000
)

type kept struct {
	all     []found
	sources [2]int
	more    int
}

func (r *codeReader) keep(list *kept, one *found) {
	switch {
	case r.resolved:
		bucket := 0
		if r.allLibrary || r.graph.needed[one.source] {
			bucket = 1
		}

		if list.sources[bucket] >= maxKeptSource {
			list.more++

			return
		}

		list.sources[bucket]++
	case len(list.all) >= maxKeptBuild:
		list.more++

		return
	default:
	}

	list.all = append(list.all, *one)
}

func (r *codeReader) ranOut(file, what string) {
	for idx := range r.gaveUp {
		if r.gaveUp[idx].hit.What == what {
			return
		}
	}

	one := plainFound(file, 0, what)
	one.source = ""
	r.gaveUp = append(r.gaveUp, one)
	r.allLibrary = true
}
