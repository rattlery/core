// Package sourcelink checks the address a publisher states for the code of a package.
package sourcelink

import (
	"errors"
	"io/fs"
	"net/url"
	"strings"
	"unicode"
)

const (
	// Max is the longest address and the longest folder, in bytes.
	Max       = 200
	scheme    = "https://"
	gitSuffix = ".git"
	digits    = "0123456789"
	hostRunes = digits + "abcdefghijklmnopqrstuvwxyz.-"
	pathRunes = hostRunes + "ABCDEFGHIJKLMNOPQRSTUVWXYZ_~/"
	punycode  = "xn--"
	minLabels = 2
	top       = "."
)

// ErrInvalid says that a text is not an address that can be shown.
var ErrInvalid = errors.New(
	"sourcelink: not an https address such as https://github.com/owner/name",
)

// Clean gives the one spelling of an address.
func Clean(raw string) (string, error) {
	if len(raw) > Max || len(raw) < len(scheme) || !strings.EqualFold(raw[:len(scheme)], scheme) {
		return "", ErrInvalid
	}

	host, path, _ := strings.Cut(raw[len(scheme):], "/")
	host = strings.ToLower(host)
	path = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(path, "/"), gitSuffix), "/")

	if !validHost(host) || !validPath(path) {
		return "", ErrInvalid
	}

	return scheme + host + "/" + path, nil
}

// FromRemote turns the address of a git remote into a web address, without its user or token.
func FromRemote(remote string) (string, bool) {
	from, found := split(strings.TrimSpace(remote))
	if !found {
		return "", false
	}

	address, err := Clean(scheme + webHost(from.host) + "/" + strings.TrimPrefix(from.path, "/"))

	return address, err == nil
}

// ValidFolder is true of a plain relative path inside a repository, and of none for its top.
func ValidFolder(folder string) bool {
	if folder == "" {
		return true
	}

	return len(folder) <= Max && folder != top && fs.ValidPath(folder) &&
		!strings.ContainsFunc(folder, func(char rune) bool {
			return char == '\\' || unicode.IsControl(char) || unicode.Is(unicode.Cf, char)
		})
}

type place struct{ host, path string }

func webHost(host string) string {
	switch host = strings.ToLower(host); host {
	case "ssh.github.com":
		return "github.com"
	case "altssh.gitlab.com":
		return "gitlab.com"
	default:
		return host
	}
}

func split(remote string) (place, bool) {
	if strings.Contains(remote, "://") {
		return splitAddress(remote)
	}

	before, path, colon := strings.Cut(remote, ":")
	if !colon || strings.ContainsAny(before, `/\`) {
		return place{host: "", path: ""}, false
	}

	return place{host: before[strings.LastIndex(before, "@")+1:], path: path}, true
}

func splitAddress(remote string) (place, bool) {
	none := place{host: "", path: ""}

	parsed, err := url.Parse(remote)
	if err != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return none, false
	}

	web := parsed.Scheme == "https" && parsed.Port() == ""
	if !web && parsed.Scheme != "ssh" && parsed.Scheme != "git" {
		return none, false
	}

	return place{host: parsed.Hostname(), path: parsed.EscapedPath()}, true
}

func validHost(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < minLabels || strings.Trim(host, hostRunes) != "" ||
		strings.Trim(labels[len(labels)-1], digits) == "" {
		return false
	}

	for _, label := range labels {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") ||
			strings.HasPrefix(label, punycode) {
			return false
		}
	}

	return true
}

func validPath(path string) bool {
	return path != top && fs.ValidPath(path) && strings.Trim(path, pathRunes) == ""
}
