package recheck

const (
	Program = "antt"
	verb    = "report"
	noCache = "--no-cache"
)

func Command(dir string) []string {
	return []string{Program, verb, dir, noCache}
}
