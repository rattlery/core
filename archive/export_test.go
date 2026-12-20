package archive

func Block(path, leaf string, size int64) [block]byte {
	kinds := map[string]kind{"d": dirKind, "f": fileKind, "x": execKind}

	return header(path, kinds[leaf], size)
}
