package claims

import (
	"regexp"
	"strconv"
)

var escape = regexp.MustCompile(`\\(\r\n|[0-7]{1,3}|(?s:.))?`)

// unescaped gives what Bazel reads for the body of a string. A body with any other escape than a
// quote, a backslash, a line break or a printable ASCII character comes back as written and not ok.
func unescaped(body string) (string, bool) {
	read := true
	out := escape.ReplaceAllStringFunc(body, func(found string) string {
		switch rest := found[1:]; rest {
		case "\n", "\r\n":
			return ""
		case `\`, `'`, `"`:
			return rest
		default:
			code, err := strconv.ParseUint(rest, 8, 8)
			if err != nil || code < ' ' || code > '~' {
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

// tokenValue is tokenString, except that a raw string is read as written.
func tokenValue(tokens []string, idx int) string {
	token := tokens[idx]
	if idx > 0 && tokens[idx-1] == "r" {
		return token[1 : len(token)-1]
	}

	return tokenString(token)
}

// tokenString gives what a token that is a string with its quotes stands for.
func tokenString(token string) string {
	out, _ := unescaped(token[1 : len(token)-1])

	return out
}
