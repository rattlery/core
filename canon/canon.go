// Package canon reads and writes canonical JSON.
package canon

import "encoding/base64"

const (
	MaxInput  = 1048576
	MaxDepth  = 8
	MaxNumber = 9007199254740991
)

type Kind uint8

const (
	Object Kind = iota + 1
	Array
	String
	Bool
	Number
)

type Member struct {
	Key   string
	Value Value
}

//nolint:govet // the field order is the contract
type Value struct {
	Kind    Kind
	Members []Member
	Items   []Value
	Text    string
	Flag    bool
	Number  uint64
}

type Error struct{ Code string }

const (
	codeEmpty       = "EMPTY"
	codeTooLarge    = "TOO_LARGE"
	codeBadUTF8     = "BAD_UTF8"
	codeBOM         = "BOM"
	codeWhitespace  = "WHITESPACE"
	codeSyntax      = "SYNTAX"
	codeTrailing    = "TRAILING"
	codeDepth       = "DEPTH"
	codeNull        = "NULL"
	codeNumber      = "NUMBER"
	codeNumberRange = "NUMBER_RANGE"
	codeEscape      = "ESCAPE"
	codeSurrogate   = "SURROGATE"
	codeNUL         = "NUL"
	codeControl     = "CONTROL"
	codeDupKey      = "DUP_KEY"
	codeKeyOrder    = "KEY_ORDER"
	codeValue       = "VALUE"
	codeBase64      = "BASE64"
)

func (e *Error) Error() string {
	return "canon: " + e.Code
}

func zero() Value {
	return scalar(0)
}

func scalar(kind Kind) Value {
	return Value{Kind: kind, Members: nil, Items: nil, Text: "", Flag: false, Number: 0}
}

func fail(code string) error {
	return &Error{Code: code}
}

func capFor(limit int) int {
	return min(max(limit, 0), MaxInput)
}

func EncodeBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

func DecodeBase64(text string) ([]byte, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || EncodeBase64(data) != text {
		return nil, fail(codeBase64)
	}

	return data, nil
}
