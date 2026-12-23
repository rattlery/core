// Package claims turns an antt report or a Bazel package into the claimed properties and their names.
package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	statusProved  = "proved"
	statusAssumed = "assumed"
	nameHashBytes = 8
)

const (
	MaxProperties = 10000
	MaxBytes      = 8 << 20
)

var (
	ErrBad   = errors.New("the hub cannot take this package")
	ErrBuild = errors.New("the Bazel build did not prove the package")
)

type Property struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	Says      string `json:"says,omitempty"`
	Scope     string `json:"scope,omitempty"`
	Covers    string `json:"covers,omitempty"`
	Statement string `json:"statement,omitempty"`
}

//nolint:tagliatelle // the hub's claims contract is snake_case
type Claims struct {
	Rattlec         string     `json:"rattlec"`
	CompilerHash    string     `json:"compiler_hash"`
	Properties      []Property `json:"properties"`
	UnprovedModules []string   `json:"unproved_modules"`
	Axioms          int        `json:"axioms"`
	Holes           int        `json:"holes"`
	ContractShare   float64    `json:"contract_share"`
}

type declaration struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type holes struct {
	Declarations int `json:"declarations"`
}

type module struct {
	Name    string `json:"name"`
	Verdict string `json:"verdict"`
}

//nolint:tagliatelle // antt's report keys are snake_case
type report struct {
	Antt         any           `json:"antt"`
	KernelBuild  any           `json:"kernel_build"`
	Axioms       []any         `json:"axioms"`
	Declarations []declaration `json:"declarations"`
	Modules      []module      `json:"modules"`
	Holes        holes         `json:"holes"`
}

func Convert(raw []byte, compilerHash string) ([]byte, error) {
	var rep report

	err := json.Unmarshal(raw, &rep)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBad, err)
	}

	claims := Claims{
		Rattlec:         version(&rep),
		CompilerHash:    compilerHash,
		Properties:      []Property{},
		UnprovedModules: []string{},
		Axioms:          len(rep.Axioms),
		Holes:           rep.Holes.Declarations,
		ContractShare:   0,
	}

	proved := 0

	for _, decl := range rep.Declarations {
		status := property(decl.Status)
		if status == statusProved {
			proved++
		}

		claims.Properties = append(
			claims.Properties,
			Property{
				Name:      Name(decl.Name),
				Status:    status,
				Says:      "",
				Scope:     "",
				Covers:    "",
				Statement: "",
			},
		)
	}

	if len(rep.Declarations) > 0 {
		claims.ContractShare = float64(proved) / float64(len(rep.Declarations))
	}

	for _, mod := range rep.Modules {
		if mod.Verdict != "accepted" {
			claims.UnprovedModules = append(claims.UnprovedModules, Name(mod.Name))
		}
	}

	return encode(&claims)
}

// Name is a declaration or module name as claimed: a long one is cut and ends in a hash of the whole.
func Name(full string) string {
	if len(full) <= maxName {
		return full
	}

	sum := sha256.Sum256([]byte(full))
	mark := "#" + hex.EncodeToString(sum[:nameHashBytes])

	return clip(full, maxName-len(mark)) + mark
}

func version(rep *report) string {
	parts := []string{}

	if rep.Antt != nil {
		parts = append(parts, fmt.Sprint(rep.Antt))
	}

	if rep.KernelBuild != nil {
		parts = append(parts, "kernel "+fmt.Sprint(rep.KernelBuild))
	}

	return strings.Join(parts, " ")
}

func property(status string) string {
	switch status {
	case "admitted", "accepted":
		return statusProved
	case "axiom":
		return statusAssumed
	default:
		return "failed"
	}
}

func encode(claims *Claims) ([]byte, error) {
	if claims.Rattlec == "" {
		return nil, fmt.Errorf("%w: no antt version in the report", ErrBad)
	}

	if len(claims.Properties) > MaxProperties {
		return nil, fmt.Errorf("%w: more than %d properties", ErrBad, MaxProperties)
	}

	large := fmt.Errorf("%w: over %d bytes", ErrBad, MaxBytes)

	// Encoding never makes a text shorter, and many properties can share one long name.
	least := 0
	for idx := range claims.Properties {
		least += len(claims.Properties[idx].Says) + len(claims.Properties[idx].Scope)
	}

	if least > MaxBytes {
		return nil, large
	}

	out, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("encode claims: %w", err)
	}

	if len(out) > MaxBytes {
		return nil, large
	}

	return out, nil
}
