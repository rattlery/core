// Package shape reads and writes the canonical JSON values that trust files are made of.
//
//nolint:gocritic,exhaustruct_v5 // canon.Value is a plain value type, and a partial one is meant
package shape

import (
	"github.com/rattlery/core/canon"
)

const maxASCII = 0x7f

type Object map[string]canon.Value

func Parse(data []byte, limit int) (canon.Value, bool) {
	if len(data) > limit {
		return canon.Value{}, false
	}

	for _, char := range data {
		if char > maxASCII {
			return canon.Value{}, false
		}
	}

	val, err := canon.Parse(data, limit)

	return val, err == nil
}

func Encode(val canon.Value) []byte {
	out, err := canon.Encode(val, canon.MaxInput)
	if err != nil {
		return nil
	}

	return out
}

func Members(val canon.Value, keys ...string) (Object, bool) {
	return objectOf(val, keys, nil)
}

func Optional(val canon.Value, required, optional []string) (Object, bool) {
	return objectOf(val, required, optional)
}

func objectOf(val canon.Value, required, optional []string) (Object, bool) {
	if val.Kind != canon.Object {
		return nil, false
	}

	out := make(Object, len(val.Members))
	for _, member := range val.Members {
		out[member.Key] = member.Value
	}

	for _, key := range required {
		if _, ok := out[key]; !ok {
			return nil, false
		}
	}

	if len(out) != len(required)+countPresent(out, optional) {
		return nil, false
	}

	return out, true
}

func countPresent(obj Object, keys []string) int {
	count := 0

	for _, key := range keys {
		if _, ok := obj[key]; ok {
			count++
		}
	}

	return count
}

func Text(val canon.Value) (string, bool) {
	return val.Text, val.Kind == canon.String
}

func Number(val canon.Value) (int64, bool) {
	if val.Kind != canon.Number || val.Number > canon.MaxNumber {
		return 0, false
	}

	return int64(val.Number), true
}

//nolint:revive // value and ok, as the other readers
func Flag(val canon.Value) (bool, bool) {
	return val.Flag, val.Kind == canon.Bool
}

func Bytes(val canon.Value, size int) ([]byte, bool) {
	text, ok := Text(val)
	if !ok {
		return nil, false
	}

	data, err := canon.DecodeBase64(text)
	if err != nil || len(data) != size {
		return nil, false
	}

	return data, true
}

func Str(text string) canon.Value { return canon.Value{Kind: canon.String, Text: text} }

func Num(number int64) canon.Value {
	return canon.Value{Kind: canon.Number, Number: uint64(max(number, 0))}
}

func Bool(flag bool) canon.Value { return canon.Value{Kind: canon.Bool, Flag: flag} }

func Obj(members ...canon.Member) canon.Value {
	return canon.Value{Kind: canon.Object, Members: members}
}

func Arr(items ...canon.Value) canon.Value { return canon.Value{Kind: canon.Array, Items: items} }

func Field(key string, val canon.Value) canon.Member { return canon.Member{Key: key, Value: val} }
