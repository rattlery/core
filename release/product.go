package release

import (
	"slices"
	"strings"
)

// Product is a thing the release key signs releases of.
type Product string

const (
	Rtly    Product = "rtly"
	Editors Product = "editors"
)

// Repo is the GitHub repository that publishes the product, empty for no product.
func (p Product) Repo() string {
	switch p {
	case Rtly, Editors:
		return "rattlery/" + string(p)
	default:
		return ""
	}
}

// Listed names the files checksums.txt of this version must list. It is nil when there is no such release.
func (p Product) Listed(version string) []string {
	if !plain(version) {
		return nil
	}

	switch p {
	case Rtly:
		return []string{
			"rtly_linux_amd64.tar.gz", "rtly_linux_arm64.tar.gz",
			"rtly_darwin_arm64.tar.gz", "rtly_windows_amd64.zip",
		}
	case Editors:
		end := strings.TrimPrefix(version, "v") + ".vsix"

		return []string{
			"rattlery-" + end,
			"rattlery-linux-x64-" + end,
			"rattlery-linux-arm64-" + end,
			"rattlery-darwin-arm64-" + end,
			"rattlery-win32-x64-" + end,
			"rattlery-win32-arm64-" + end,
			"editors.spdx.json",
		}
	default:
		return nil
	}
}

// Files names every file a release of this version carries before it is signed.
func (p Product) Files(version string) []string {
	files := p.Listed(version)
	if files == nil {
		return nil
	}

	if p == Rtly {
		files = append(files,
			"rtly_linux_amd64.mcpb", "rtly_linux_arm64.mcpb",
			"rtly_darwin_arm64.mcpb", "rtly_windows_amd64.mcpb", "rtly.rb")
	}

	return append(slices.Clip(files), "checksums.txt")
}
