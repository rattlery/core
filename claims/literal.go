package claims

import (
	"regexp"
	"strconv"
)

var escape = regexp.MustCompile(`\\(\r\n|[0-7]{1,3}|(?s:.))?`)

// unescaped gives what Bazel reads for the body of a string. A body with an escape that Bazel
// refuses, or a NUL, which parts the entries of a value, comes back as written and not ok.
func unescaped(body string) (string, bool) {
	read := true
	out := escape.ReplaceAllStringFunc(body, func(found string) string {
		switch rest := found[1:]; rest {
		case "\n", "\r\n":
			return ""
		case "n":
			return "\n"
		case "r":
			return "\r"
		case "t":
			return "\t"
		case `\`, `'`, `"`:
			return rest
		default:
			code, err := strconv.ParseUint(rest, 8, 8)
			if err != nil || code == 0 {
				read = false

				return found
			}

			return string([]byte{byte(code)})
		}
	})

	if !read {
		return body, false
	}

	return out, true
}

// tokenString gives what a token that is a string with its quotes stands for.
func tokenString(token string) string {
	out, _ := unescaped(token[1 : len(token)-1])

	return out
}
