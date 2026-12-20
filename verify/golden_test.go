package verify_test

func (s sheet) records() []map[string]string {
	out := make([]map[string]string, 0, len(s.rows))

	for _, row := range s.rows {
		record := make(map[string]string, len(row))
		for i, cell := range row {
			record[s.columns[i]] = cell
		}

		out = append(out, record)
	}

	return out
}
