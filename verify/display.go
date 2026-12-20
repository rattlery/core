package verify

import (
	"github.com/rattlery/core/canon"
)

func Display(_ string, data []byte) error {
	value, err := canon.Parse(data, canon.MaxInput)
	if err != nil {
		return fail(CodeBadFormat, "not canonical")
	}

	for _, member := range value.Members {
		if member.Key == "format" {
			if member.Value.Kind == canon.Number && member.Value.Number == 1 {
				return nil
			}

			break
		}
	}

	return fail(CodeBadFormat, "")
}
