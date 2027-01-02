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

	host, known := webHost(from)
	if !known {
		return "", false
	}

	address, err := Clean(scheme + host + "/" + strings.TrimPrefix(from.path, "/"))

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

type place struct {
	host, path string
	ssh        bool
}

// webHost gives the host of the web address, and false for an ssh alias that could name another one.
func webHost(from place) (string, bool) {
	host := strings.ToLower(from.host)
	if !from.ssh {
		return host, true
	}

	switch host {
	case "ssh.github.com":
		return "github.com", true
	case "altssh.gitlab.com":
		return "gitlab.com", true
	default:
		return aliased(host)
	}
}

func aliased(host string) (string, bool) {
	for _, forge := range []string{"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"} {
		rest, starts := strings.CutPrefix(host, forge)
		if starts && (rest == "" || rest[0] == '-' || rest[0] == '_') {
			return forge, true
		}

		if strings.Contains(host, forge) {
			return "", false
		}
	}

	return host, true
}

func split(remote string) (place, bool) {
	if strings.Contains(remote, "://") {
		return splitAddress(remote)
	}

	before, path, colon := strings.Cut(remote, ":")
	if !colon || strings.ContainsAny(before, `/\`) {
		return place{host: "", path: "", ssh: false}, false
	}

	return place{host: before[strings.LastIndex(before, "@")+1:], path: path, ssh: true}, true
}

func splitAddress(remote string) (place, bool) {
	none := place{host: "", path: "", ssh: false}

	parsed, err := url.Parse(remote)
	if err != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return none, false
	}

	web := parsed.Scheme == "https" && parsed.Port() == ""
	if !web && parsed.Scheme != "ssh" && parsed.Scheme != "git" {
		return none, false
	}

	return place{
		host: parsed.Hostname(),
		path: parsed.EscapedPath(),
		ssh:  parsed.Scheme == "ssh",
	}, true
}

func validHost(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < minLabels || strings.Trim(host, hostRunes) != "" ||
		strings.Trim(
			labels[len(labels)-1],
			digits,
		) == "" || strings.Contains(labels[len(labels)-1], "-") {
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
