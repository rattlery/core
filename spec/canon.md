# Canonical JSON

Version 1. This is the contract for `core/canon`. A hash of canonical bytes names a value, so exactly one byte string spells each value and a reader accepts no other. The vectors in `testdata/canon` are part of the contract.

## Scope

`Parse(data)` returns a value or one error code. `Encode(value)` returns bytes. `Parse` accepts canonical bytes only. It has no lenient mode and no second grammar. A format that wants a field set, a type or a smaller size cap checks that after `Parse`, in its own contract.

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
- The input is at most 1048576 bytes. A caller may set a lower cap before calling.

## Errors

`Parse` checks in this order and returns the first that fails.

1. Size: `EMPTY`, then `TOO_LARGE`.
2. The whole input is UTF-8, else `BAD_UTF8`.
3. The input does not start with EF BB BF, else `BOM`.
4. Scan left to right. The first violation, by byte offset, gives the code.

| Code | When |
| --- | --- |
| `EMPTY` | No bytes. |
| `TOO_LARGE` | More than 1048576 bytes. |
| `BAD_UTF8` | The input is not valid UTF-8. |
| `BOM` | The input starts with EF BB BF. |
| `WHITESPACE` | A space, tab, line feed or carriage return outside a string. |
| `SYNTAX` | Any other break of the grammar, including an input that ends early. |
| `TRAILING` | A byte that is not whitespace after the top-level value. |
| `DEPTH` | A `{` or `[` that would be the ninth level. |
| `NULL` | The token `null`. |
| `NUMBER` | A number that breaks the grammar. |
| `NUMBER_RANGE` | A canonical number above 9007199254740991. |
| `ESCAPE` | An escape the canonical form does not use, or that is not valid. |
| `SURROGATE` | A `\u` escape of D800 to DFFF, in any case, alone or paired. |
| `NUL` | A raw 00 byte or a `\u0000` escape in a string. |
| `CONTROL` | A raw byte from 01 to 1F in a string. |
| `DUP_KEY` | A key equal to the one before it. |
| `KEY_ORDER` | A key less than the one before it. A key that repeats an earlier, non-adjacent key is this code. |

How the scan picks a code:

- Outside a string, a whitespace byte is `WHITESPACE`. After the top-level value any other byte is `TRAILING`. Anywhere else a byte the grammar does not allow, and the end of input, are `SYNTAX`.
- A value that starts with `n` is `NULL` when the next three bytes are `ull`. A value that starts with `-` is `NUMBER`. Any other word, including `True`, `nul`, `NaN` and `Infinity`, is `SYNTAX`.
- A number token is the longest run of the bytes 0-9 . e E + - from its first byte. A token that is not `0` or a nonzero digit followed by digits is `NUMBER`. A token that is canonical but above the limit is `NUMBER_RANGE`. A byte after the token is judged by the surrounding rule, so `1x` is `TRAILING` at top level and `SYNTAX` inside an array.
- A `{` or `[` is `DEPTH` at its own offset, before anything after it is read.
- In a string, a byte 00 is `NUL` and a byte 01 to 1F is `CONTROL`. A backslash at the end of input is `SYNTAX`. A backslash before any byte not named in the escape rule is `ESCAPE`. After `\u`, a byte that is not a hex digit is `ESCAPE`, and the end of input is `SYNTAX`. With four hex digits read: D800 to DFFF is `SURROGATE`, 0000 is `NUL`, and any value that is not the exact spelling of the escape rule (a character with a shorter form, a value from 0020 up, or an uppercase digit) is `ESCAPE`. A string that never closes is `SYNTAX`.
- A key is compared when its closing quote is read, before the `:`.

## Encode

`Encode` writes the one spelling above. It returns an error, and never partial bytes, for a number above 9007199254740991, a string that is not valid UTF-8 or holds U+0000, an object with a repeated key, and nesting deeper than 8. It sorts keys itself. For every input `Encode(Parse(x))` is `x`, and for every value it accepts `Parse(Encode(v))` is `v`.

## Vectors

All files are in `testdata/canon`. The bytes of a file are the input, with no added newline.

| Path | What |
| --- | --- |
| `valid/*.json` | Canonical inputs. `Parse` must accept each, and `Encode` of the result must give the same bytes. |
| `refuse.tsv` | One line per input that must be refused: file name without `.json` in `refuse/`, the code, then `go`, `py` and `js` columns, then a note. |

The file column of one line is `repeat:20:1048577`: a hex byte and a count, meaning that many copies of the byte. The reader columns say whether Go `encoding/json` 1.27.5, Python `json` 3.15.3 and Node `JSON.parse` 26.15.1 accept the file (`ok` or `err`). Python gets the bytes, Node gets the file read as UTF-8, and Go unmarshals into `any`. Where a column is `ok`, a standard parser takes bytes that this contract refuses. Where the columns or the values differ, the parsers read the same bytes differently: the note says how.

## Where this differs from the accept draft

The earlier draft parser in `accept/` took whitespace, `null`, fractions, exponents, negatives, leading zeros and any number size, took nesting of 9 levels, and took every escape. The architecture says otherwise and wins. Accept version 2 maps a `canon` code to its own reject code. A manifest string with no escapes and only ASCII is a rule of `manifest.md`, not of this file.
