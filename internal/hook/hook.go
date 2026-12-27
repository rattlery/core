// Package hook gives this module the readers that claims owns and does not publish.
package hook

// Declared is what a BUILD file declares, by name.
type Declared struct {
	Libraries, Binaries []string
}

// Set by claims when it is imported.
var (
	ReadAntt     func(text string) (code, plain string) //nolint:gochecknoglobals // claims fills it
	LibraryNames func(build string) (Declared, bool)    //nolint:gochecknoglobals // claims fills it
	RustCode     func(source string) string             //nolint:gochecknoglobals // claims fills it
)
