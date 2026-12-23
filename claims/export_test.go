package claims

func MaskedAntt(text string) string { return maskAntt(text) }

func RustGroupEnd(text string, start int) int {
	return rustEnd(text, start, onlyBraces, func(int, int) {})
}

func BraceEnds(text string) []int { return rustCloses(text) }

func AnttGroupEnd(text string, start int) int { return anttEnd(text, start) }
