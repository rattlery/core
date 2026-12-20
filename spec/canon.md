# Canonical JSON

Version 1. This is the contract for `core/canon`. A hash of canonical bytes names a value, so exactly one byte string spells each value and a reader accepts no other. The vectors in `testdata/canon` are part of the contract. The Go signatures below are the single source: the architecture document follows them.

## Go API

```go
package canon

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

type Value struct {
    Kind    Kind
    Members []Member
    Items   []Value
    Text    string
    Flag    bool
    Number  uint64
}

type Error struct{ Code string }

func (e *Error) Error() string

func Parse(data []byte, max int) (Value, error)
func Encode(v Value, max int) ([]byte, error)
func EncodeBase64(data []byte) string
func DecodeBase64(text string) ([]byte, error)
```

- Only the field that belongs to the kind is used: `Members` for an object, `Items` for an array, `Text` for a string, `Flag` for a boolean, `Number` for a number. `Parse` leaves every other field zero, and an empty `Members` or `Items` is nil. `Encode` ignores the other fields.
- `Parse` gives members in document order, which is ascending. `Encode` sorts members itself, bytewise by key.
- `max` is the caller's cap in bytes. The cap in force is `max` limited to `MaxInput`. A `max` below 0 is 0. A caller never raises the cap above `MaxInput`.
- Every error is an `*Error` whose `Code` is a code of this file.

## Scope

`Parse` accepts canonical bytes only. It has no lenient mode and no second grammar. A format that wants a field set, a type or a smaller size cap checks the field set and types after `Parse`, and passes its cap as `max`.

## Values

| Kind | Notes |
| --- | --- |
| object | Members in strictly ascending key order. Keys are strings. |
| array | Any values. |
| string | A sequence of Unicode scalar values, with no U+0000. |
| boolean | `true` or `false`. |
| number | A whole number from 0 to 9007199254740991 (2^53 - 1). |

There is no null. The top-level value may be of any kind.

## Grammar

ABNF of RFC 5234. The input is one `value` with nothing before or after it.

```abnf
value  = object / array / string / number / %s"true" / %s"false"
object = "{" [ member *( "," member ) ] "}"
member = string ":" value
array  = "[" [ value *( "," value ) ] "]"
number = "0" / ( %x31-39 *DIGIT )
string = DQUOTE *char DQUOTE
char   = %x20-21 / %x23-5B / %x5D-10FFFF / escape
escape = %x5C ( DQUOTE / %x5C / %s"b" / %s"f" / %s"n" / %s"r" / %s"t" )
       / %x5C %s"u000" ( %x31-37 / %s"b" / %s"e" / %s"f" )
       / %x5C %s"u001" ( DIGIT / %x61-66 )
```

The rest is prose, and the prose is binding.

- Whitespace is never allowed, outside a string or at either end. There is no trailing newline.
- A number is at most 9007199254740991. A number has no sign, no leading zero, no fraction and no exponent. `0` is the only number that starts with 0.
- The input is UTF-8 as RFC 3629 defines it: no overlong form, no surrogate code point, nothing above U+10FFFF. There is no byte order mark. Bytes outside a string are ASCII.
- A string holds every scalar value except U+0000, and holds each as raw UTF-8, with these exceptions. U+0022 is `\"` and U+005C is `\\`. U+0008, U+0009, U+000A, U+000C and U+000D are `\b`, `\t`, `\n`, `\f` and `\r`. The other controls U+0001 to U+001F are `\u00` and two lowercase hex digits. Nothing else is escaped. U+007F, U+002F, U+2028, U+2029, U+FEFF and non-characters stay raw. A string is never normalised, and two strings are equal only when their bytes are.
- Object keys follow the string rule. Keys are compared by the bytes of their UTF-8 form after unescaping, never by the escaped text and never by UTF-16 units. Each key must be greater than the one before it. The empty key sorts first, and a key sorts after its own prefix.
- Nesting is at most 8 containers deep. The outermost object or array is level 1. A scalar adds no level.
- The input is at most 1048576 bytes.

## Errors

`Parse` checks in this order and returns the first that fails.

1. Size. Empty input is `EMPTY` whatever the cap, so a cap of 0 gives `EMPTY` for empty input and `TOO_LARGE` for any other. Then more bytes than the cap in force is `TOO_LARGE`.
2. The whole input is UTF-8, else `BAD_UTF8`.
3. The input does not start with EF BB BF, else `BOM`.
4. Scan left to right. The violation that starts at the lowest byte offset gives the code. A token starts at its first byte, an escape at its backslash.

| Code | When |
| --- | --- |
| `EMPTY` | No bytes. |
| `TOO_LARGE` | More bytes than the cap in force. |
| `BAD_UTF8` | The input is not valid UTF-8. |
| `BOM` | The input starts with EF BB BF. |
| `WHITESPACE` | A space, tab, line feed or carriage return outside a string. |
| `SYNTAX` | Any other break of the grammar, including an input that ends early. |
| `TRAILING` | A byte that is not whitespace after the top-level value. |
| `DEPTH` | A `{` or `[` that would be the ninth level. |
| `NULL` | The word `null` where a value starts. |
| `NUMBER` | A number that breaks the grammar. |
| `NUMBER_RANGE` | A canonical number above 9007199254740991. |
| `ESCAPE` | An escape the canonical form does not use, or that is not valid. |
| `SURROGATE` | A `\u` escape of D800 to DFFF, in any case, alone or paired. |
| `NUL` | A raw 00 byte or a `\u0000` escape in a string. |
| `CONTROL` | A raw byte from 01 to 1F in a string, not after a backslash. |
| `DUP_KEY` | A key equal to the one before it. |
| `KEY_ORDER` | A key less than the one before it. A key that repeats an earlier, non-adjacent key is this code. |

How the scan picks a code:

- Outside a string, a whitespace byte is `WHITESPACE`. After the top-level value any other byte is `TRAILING`. Anywhere else a byte the grammar does not allow, and the end of input, are `SYNTAX`.
- Where an object key is expected, any byte other than a quote is `SYNTAX` (or `WHITESPACE` for a whitespace byte). So `{null:1}`, `{-1:1}` and `{true:1}` are `SYNTAX`.
- Where a value is expected, a byte `-` is `NUMBER`. A byte that is an ASCII letter starts a word, the longest run of ASCII letters from there. The word `null` is `NULL`. The words `true` and `false` are values. Any other word is `SYNTAX`, so `truex`, `nullx`, `nul`, `True`, `NaN` and `Infinity` are `SYNTAX`. A non-letter after a word is judged by the surrounding rule, so `true1` is `TRAILING` at top level and `SYNTAX` inside an array.
- A number token is the longest run of the bytes 0-9 . e E + - from its first byte. A token that is not `0` or a nonzero digit followed by digits is `NUMBER`. A canonical token with more than 16 digits, or with 16 digits that compare above 9007199254740991, is `NUMBER_RANGE`. The comparison is by length and then by digit, never by converting the token to an integer, so a token of any length is judged the same way. A byte after the token is judged by the surrounding rule, so `1x` is `TRAILING` at top level and `SYNTAX` inside an array.
- A `{` or `[` is `DEPTH` at its own offset, before anything after it is read.
- In a string, a byte 00 is `NUL` and a byte 01 to 1F is `CONTROL`. After a backslash, a byte 00 to 1F is `ESCAPE`, not `NUL` or `CONTROL`. A backslash at the end of input is `SYNTAX`. A backslash before any byte not named in the escape rule is `ESCAPE`. After `\u`, a byte that is not a hex digit, whatever it is, is `ESCAPE`, and the end of input is `SYNTAX`. With four hex digits read: D800 to DFFF is `SURROGATE`, 0000 is `NUL`, and any value that is not the exact spelling of the escape rule (a character with a shorter form, a value from 0020 up, or an uppercase digit) is `ESCAPE`. A string that never closes is `SYNTAX`.
- A key is compared when its closing quote is read, before the `:`.

## Encode

`Encode(v, max)` writes the one spelling above. It returns an error, and never partial bytes, with these codes: `VALUE` for a kind that is not one of the five, `NUMBER_RANGE` for a number above 9007199254740991, `BAD_UTF8` for a string that is not valid UTF-8, `NUL` for a string that holds U+0000, `DUP_KEY` for an object with a repeated key, `DEPTH` for nesting deeper than 8, and `TOO_LARGE` when the output is longer than the cap in force. `max` means what it means for `Parse`. An empty object is `{}` and an empty array is `[]`, whatever the slice holds. For every input `Encode(Parse(x, max), max)` is `x`, and for every value that `Encode(v, max)` accepts, `Parse(Encode(v, max), max)` is `v`.

## Base64

Every format that holds bytes in a string uses this and nothing else. The text is standard base64 of RFC 4648 section 4: the alphabet `A-Z a-z 0-9 + /`, `=` padding, and no other byte. The length is a multiple of 4. There are no line breaks and no spaces. The padding is exactly what the byte count needs, so 1 byte is two characters and `==`, 2 bytes are three characters and `=`, and 3 bytes need none. The bits left over in the last character are zero, so one byte string has one text. The empty byte string is the empty text.

`DecodeBase64` refuses every other text with the one code `BASE64`: the URL-safe alphabet, missing or extra padding, padding in the middle, whitespace or line breaks, and non-zero left-over bits. `EncodeBase64` never fails. The vectors are in `base64.tsv`. A hash is not base64: its form is set by each format.

## Vectors

All files are in `testdata/canon`. The bytes of an input file are the input, with no added newline.

| Path | What |
| --- | --- |
| `valid/*.json` | Canonical inputs. `Parse` must accept each, and `Encode` of the result must give the same bytes. |
| `refuse.tsv` | One line per input that must be refused: file name without `.json` in `refuse/`, the code, then `go`, `py` and `js` columns, then a note. |
| `caps.tsv` | Lines of path, cap and result: an input from `valid/` or `refuse/` parsed with that `max` gives `ok` or the code. |
| `base64.tsv` | Lines `ok`, bytes in hex, text: both directions must hold. Lines `refuse`, the text in hex, a note: `DecodeBase64` gives `BASE64`. The first vectors are those of RFC 4648 section 10. |

The file column of one line of `refuse.tsv` is `repeat:20:1048577`: a hex byte and a count, meaning that many copies of the byte. The reader columns say whether Go `encoding/json` 1.27.5, Python `json` 3.15.3 and Node `JSON.parse` 26.15.1 accept the file (`ok` or `err`). Python gets the bytes, Node gets the file read as UTF-8, and Go unmarshals into `any`. Where a column is `ok`, a standard parser takes bytes that this contract refuses. Where the columns or the values differ, the parsers read the same bytes differently: the note says how.

## Accept mapping

The accept checker calls `Parse` with a cap of 65536 and maps the code to its own reject code. The accept contract version 2 keeps this table.

| Canon code | Accept code |
| --- | --- |
| `EMPTY` | `MANIFEST_SIZE` |
| `TOO_LARGE` | `MANIFEST_SIZE` |
| `BAD_UTF8` | `SYNTAX` |
| `BOM` | `NOT_CANONICAL` |
| `WHITESPACE` | `NOT_CANONICAL` |
| `SYNTAX` | `SYNTAX` |
| `TRAILING` | `SYNTAX` |
| `DEPTH` | `SYNTAX` |
| `NULL` | `NOT_CANONICAL` |
| `NUMBER` | `NOT_CANONICAL` |
| `NUMBER_RANGE` | `NOT_CANONICAL` |
| `ESCAPE` | `NOT_CANONICAL` |
| `SURROGATE` | `NOT_CANONICAL` |
| `NUL` | `SYNTAX` |
| `CONTROL` | `SYNTAX` |
| `DUP_KEY` | `DUPLICATE_KEY` |
| `KEY_ORDER` | `NOT_CANONICAL` |

The rule behind the table: a code is `NOT_CANONICAL` when a lenient RFC 8259 reader would take the input and read a value. The two codes that cover both a valid and an invalid spelling, `NUL` and `CONTROL`, map to `SYNTAX`. A repeat of a key that is not next to its first use is `NOT_CANONICAL`, and no longer `DUPLICATE_KEY`.

## Where this differs from the accept draft

`spec/accept.md` is the earlier lenient draft. It is due to be replaced by accept version 2 and is not edited here. It took whitespace, `null`, fractions, exponents, negatives, leading zeros and any number size, took nesting of 9 levels, and took every escape. This file wins. A manifest string with no escapes and only ASCII is a rule of `manifest.md`, not of this file.
