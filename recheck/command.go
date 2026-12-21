package recheck

const (
	Program = "antt"
	verb    = "report"
	noCache = "--no-cache"

	MaxReport = 16 << 20
)

func Command(pkg string) []string {
	return []string{Program, verb, pkg, noCache}
}

func Env(home string) []string {
	return []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "LANG=C"}
}
