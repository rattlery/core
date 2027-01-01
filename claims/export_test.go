package claims

func MaskedAntt(text string) string { return maskAntt(text) }

func RustGroupEnd(text string, start int) int {
	return rustEnd(text, start, onlyBraces, func(int, int) {})
}

func BraceEnds(text string) []int { return rustCloses(text) }

func AnttGroupEnd(text string, start int) int { return anttEnd(text, start) }

type Spent struct{ Text, Probes, Kept, Work int }

func BuildCounted(root string, textLeft int) (Code, Spent) {
	reader := newCodeReader(root)
	reader.textBytes = maxText - textLeft
	got := reader.run()

	return got, Spent{
		Text:   reader.textBytes - (maxText - textLeft),
		Probes: reader.probes,
		Work:   reader.work,
		Kept:   len(reader.commands.all) + len(reader.foreign.all) + len(reader.unread.all),
	}
}
