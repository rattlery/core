package archive

import (
	"bytes"
	"fmt"
)

const (
	offMode    = 100
	offUID     = 108
	offGID     = 116
	offSize    = 124
	offMtime   = 136
	offSum     = 148
	offType    = 156
	offMagic   = 257
	offVersion = 263
	offPrefix  = 345
	offRest    = 500
	sumLen     = 8
	sumDigits  = 6
	sizeDigits = 11
	modeFile   = "0000644"
	modeExec   = "0000755"
	zeroID     = "0000000"
	zeroTime   = "00000000000"
	octalBase  = 8
)

type entry struct {
	path string
	size int64
	leaf kind
}

func header(path string, leaf kind, size int64) [block]byte {
	var blk [block]byte

	parts, _ := splitPath(path)

	copy(blk[:], parts.name)
	copy(blk[offMode:], modeExec)

	if leaf == fileKind {
		copy(blk[offMode:], modeFile)
	}

	copy(blk[offUID:], zeroID)
	copy(blk[offGID:], zeroID)
	copy(blk[offSize:], fmt.Sprintf("%011o", size))
	copy(blk[offMtime:], zeroTime)

	blk[offType] = '0'
	if leaf == dirKind {
		blk[offType] = '5'
	}

	copy(blk[offMagic:], "ustar")
	copy(blk[offVersion:], "00")
	copy(blk[offPrefix:], parts.prefix)

	for pos := offSum; pos < offSum+sumLen; pos++ {
		blk[pos] = ' '
	}

	copy(blk[offSum:], fmt.Sprintf("%06o", checksum(&blk)))
	blk[offSum+sumDigits] = 0

	return blk
}

func checksum(blk *[block]byte) int64 {
	var sum int64

	for pos, char := range blk {
		if pos >= offSum && pos < offSum+sumLen {
			char = ' '
		}

		sum += int64(char)
	}

	return sum
}

func octal(field []byte) (int64, bool) {
	var num int64

	for _, char := range field {
		if char < '0' || char > '7' {
			return 0, false
		}

		num = num*octalBase + int64(char-'0')
	}

	return num, len(field) > 0
}

func text(field []byte) (string, bool) {
	head, rest, _ := bytes.Cut(field, []byte{0})

	return string(head), len(bytes.Trim(rest, "\x00")) == 0
}

func sumOK(blk *[block]byte) bool {
	want, ok := octal(blk[offSum : offSum+sumDigits])

	return ok && blk[offSum+sumDigits] == 0 && blk[offSum+sumDigits+1] == ' ' &&
		want == checksum(blk)
}

func leafOf(blk *[block]byte, typ byte) (kind, bool) {
	dir := typ == '5'

	switch string(blk[offMode : offMode+len(modeExec)+1]) {
	case modeExec + "\x00":
		if dir {
			return dirKind, true
		}

		return execKind, true
	case modeFile + "\x00":
		return fileKind, !dir
	}

	return 0, false
}

func sizeOf(blk *[block]byte, leaf kind) (int64, bool) {
	size, ok := octal(blk[offSize : offSize+sizeDigits])

	return size, ok && blk[offSize+sizeDigits] == 0 && (leaf != dirKind || size == 0)
}

func fixedOK(blk *[block]byte, ent entry) bool {
	want := header("x", ent.leaf, ent.size)

	return bytes.Equal(blk[offMode:offSum], want[offMode:offSum]) &&
		bytes.Equal(blk[offType:offPrefix], want[offType:offPrefix]) &&
		bytes.Equal(blk[offRest:], want[offRest:])
}

func parseFields(blk *[block]byte) (entry, error) {
	var none entry

	if !sumOK(blk) {
		return none, CodeBadHeader
	}

	if blk[offType] != '0' && blk[offType] != '5' {
		return none, CodeBadType
	}

	leaf, leafValid := leafOf(blk, blk[offType])
	size, sizeValid := sizeOf(blk, leaf)
	ent := entry{path: "", size: size, leaf: leaf}

	if !leafValid || !sizeValid || !fixedOK(blk, ent) {
		return none, CodeBadHeader
	}

	return ent, nil
}

func parseHeader(blk *[block]byte) (entry, error) {
	ent, err := parseFields(blk)
	if err != nil {
		return ent, err
	}

	name, nameOK := text(blk[:maxName])
	prefix, prefixOK := text(blk[offPrefix:offRest])

	if !nameOK || !prefixOK {
		return ent, CodeBadHeader
	}

	ent.path = name
	if prefix != "" {
		ent.path = prefix + "/" + name
	}

	if !pathOK(ent.path) {
		return ent, CodeBadPath
	}

	want, ok := splitPath(ent.path)
	if !ok || want.prefix != prefix || want.name != name {
		return ent, CodeBadHeader
	}

	return ent, nil
}
