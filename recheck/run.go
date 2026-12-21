package recheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

var ErrReport = errors.New("recheck: bad antt report")

type Status struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Runner interface {
	Run(ctx context.Context, dir string) ([]Status, error)
}

func ParseReport(raw []byte) ([]Status, error) {
	var rep struct {
		Declarations []Status `json:"declarations"`
	}

	err := json.Unmarshal(raw, &rep)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReport, err)
	}

	return rep.Declarations, nil
}
