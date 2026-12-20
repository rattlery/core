package translog_test

import (
	"bytes"
	"crypto/sha512"
	"strconv"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/translog"
)

//nolint:ireturn // the signer is the contract type
func testSigner(tb testing.TB, name string) hybrid.Signer {
	tb.Helper()

	seed := sha512.Sum512([]byte("rattlery hybrid test vector key " + name))

	signer, err := hybrid.FromSeed(seed[:])
	if err != nil {
		tb.Fatal(err)
	}

	return signer
}

func statementKeys(tb testing.TB) func(string) (hybrid.PublicKey, translog.Role, bool) {
	tb.Helper()

	roles := map[string]translog.Role{
		"acct1":         translog.RoleAccount,
		"acct2":         translog.RoleAccount,
		"acct3":         translog.RoleAccount,
		"newkey":        translog.RoleAccount,
		"publisher":     translog.RoleAccount,
		"operator":      translog.RoleOperator,
		kindReleaseText: translog.RoleRelease,
		"job":           translog.RoleJob,
	}
	byID := map[string]translog.Role{}
	pubs := map[string]hybrid.PublicKey{}

	for name, role := range roles {
		pub := testSigner(tb, name).Public()
		byID[pub.ID()], pubs[pub.ID()] = role, pub
	}

	return func(id string) (hybrid.PublicKey, translog.Role, bool) {
		pub, ok := pubs[id]

		return pub, byID[id], ok
	}
}

func tagOf(cell string) string {
	if cell == "-" {
		return ""
	}

	return cell
}

//nolint:cyclop // one flat check for each field of the format
func TestStatements(t *testing.T) {
	t.Parallel()

	keys := statementKeys(t)

	for _, row := range table(t, "statement.tsv").rows {
		//nolint:varnamelen // short name in a short scope
		name, role, tag, nowText, file, by := row[0], row[2], row[3], row[4], row[5], row[6]
		//nolint:errcheck // the value is a fixture or a fuzz probe
		now, _ := strconv.ParseInt(
			nowText,
			10,
			64,
		)

		stmt, err := translog.ParseStatement([]byte(read(t, "statement/"+name+".json")))
		if err != nil {
			t.Errorf("%s: parse %v", name, err)

			continue
		}

		err = stmt.Verify(
			keys,
		)
		if err != nil {
			t.Errorf("%s: verify %v", name, err)

			continue
		}

		if role != "none" && role != "bundle" && string(translog.StatementRole(&stmt)) != role {
			t.Errorf("%s: role %s, want %s", name, translog.StatementRole(&stmt), role)
		}

		entry, err := translog.ParseEntry([]byte(read(t, file)))
		if err != nil {
			t.Fatal(err)
		}

		got, err := stmt.Entry(tagOf(tag), now)
		if err != nil {
			t.Errorf("%s: entry %v", name, err)

			continue
		}

		if !bytes.Equal(got.Encode(), entry.Encode()) || got.XBy() != by {
			t.Errorf("%s: entry\n%s\nwant\n%s", name, got.Encode(), entry.Encode())
		}
	}
}

func TestStatementRefusals(t *testing.T) {
	t.Parallel()

	keys := statementKeys(t)

	for _, row := range table(t, "statement/refuse.tsv").rows {
		name, check, wrapper := row[0], row[1], row[5]
		//nolint:errcheck // the value is a fixture or a fuzz probe
		now, _ := strconv.ParseInt(
			row[2],
			10,
			64,
		)

		stmt, err := translog.ParseStatement([]byte(wrapper))
		if check != "parse" {
			if err != nil {
				t.Errorf("%s: parse %v", name, err)

				continue
			}

			switch check {
			case "verify":
				err = stmt.Verify(keys)
			case "entry-unverified":
				_, err = stmt.Entry(tagOf(row[3]), now)
			default:
				err = stmt.Verify(
					keys,
				)
				if err == nil {
					_, err = stmt.Entry(tagOf(row[3]), now)
				}
			}
		}

		wantCode(t, name, err, row[4])
	}
}
