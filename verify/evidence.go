package verify

import (
	"slices"
	"strings"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/trust"
)

func badEvidence(detail string) error { return fail(CodeBadEvidence, detail) }

//nolint:gocritic // other packages' values are passed whole
func statementExpires(value canon.Value) (int64, bool) {
	for _, member := range value.Members {
		if member.Key == "expires" && member.Value.Kind == canon.Number {
			//nolint:gosec // canon bounds every number to 2^53
			return int64(member.Value.Number), true
		}
	}

	return 0, false
}

func keyedBy(by string) (string, bool) {
	for _, prefix := range []string{"key:", "operator:", "release:", "job:"} {
		if id, ok := strings.CutPrefix(by, prefix); ok {
			return id, true
		}
	}

	return "", false
}

//nolint:gocritic // the signature is the contract
func Evidence(
	entry translog.Entry,
	wrapper []byte,
	pub hybrid.PublicKey,
	bundle trust.Bundle,
	keyless Keyless,
) error {
	statement, err := translog.ParseStatement(wrapper)
	if err != nil {
		return badEvidence("statement")
	}

	if statement.Evidence() != entry.Evidence() {
		return badEvidence("evidence")
	}

	expires, ok := statementExpires(statement.Value())
	if !ok {
		return badEvidence("expires")
	}

	life := int64(translog.StatementLife)
	if entry.Kind() == "publish" {
		life = translog.PublishLife
	}

	if entry.Time() > expires || entry.Time() < expires-life {
		return badEvidence("life")
	}

	if id, keyed := keyedBy(entry.By()); keyed {
		return verifyKeyed(statement, id, pub)
	}

	switch {
	case strings.HasPrefix(entry.By(), "ci:"):
		return verifyBundle(statement, entry.By(), expires, life, bundle, keyless)
	case entry.By() == "hub", strings.HasPrefix(entry.By(), "login:"):
		return nil
	}

	return badEvidence("by")
}

//nolint:gocritic // other packages' values are passed whole
func verifyKeyed(statement translog.Statement, id string, pub hybrid.PublicKey) error {
	if statement.Key() != id || pub.ID() != id {
		return badEvidence("by")
	}

	err := statement.Verify(func(want string) (hybrid.PublicKey, translog.Role, bool) {
		return pub, translog.RoleAccount, want == pub.ID()
	})
	if err != nil {
		return badEvidence("signature")
	}

	return nil
}

//nolint:gocritic // other packages' values are passed whole
func verifyBundle(
	statement translog.Statement,
	signer string,
	expires, life int64,
	bundle trust.Bundle,
	keyless Keyless,
) error {
	if statement.Bundle() == "" || keyless == nil {
		return badEvidence("bundle")
	}

	raw, err := canon.DecodeBase64(statement.Bundle())
	if err != nil {
		return badEvidence("bundle")
	}

	digest, err := manifest.ParseHash(statement.Evidence())
	if err != nil {
		return badEvidence("digest")
	}

	parts, err := keyless.Verify(raw, digest, nil)
	if err != nil {
		return badEvidence("bundle")
	}

	if translog.CIPublisher(parts) != signer || !holds(bundle.Trust.Issuers, parts.Issuer) {
		return badEvidence("signer")
	}

	if parts.SignedAt > expires || parts.SignedAt < expires-life {
		return badEvidence("life")
	}

	return nil
}

func holds(list []string, item string) bool { return slices.Contains(list, item) }
