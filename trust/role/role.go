// Package role builds and reads the four signed role files of the trust chain.
//
//nolint:gocritic,exhaustruct_v5 // canon.Value is a plain value type, and a partial one is meant
package role

import (
	"bytes"
	"regexp"
	"time"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/trust/internal/fault"
	"github.com/rattlery/core/trust/internal/shape"
)

const (
	kindTimestamp = "timestamp"
	kindSnapshot  = "snapshot"
	kindStatus    = "status"
	kindTargets   = "targets"

	maxRole      = 8192
	signatureLen = 3373
	rootLen      = 32
	timeLayout   = "2006-01-02T15:04:05Z"
)

var (
	hexHash  = regexp.MustCompile("^[0-9a-f]{64}$")
	hashForm = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	timeForm = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
)

type File struct {
	Hash    string
	Length  int64
	Version int64
}

//nolint:govet // the field order is the contract
type Fields struct {
	Version, Expires, Cosigned, Size int64
	RootVersion                      int64
	Root, Prev                       string
	Heads, Notices, Trust, Sigstore  File
	Targets, Status, Snapshot        File
}

type Signature struct {
	KeyID string
	Sig   []byte
}

//nolint:revive // the flag picks the member set
func fileValue(file File, version bool) []canon.Member {
	members := []canon.Member{
		shape.Field("hashes", shape.Obj(shape.Field("sha256", shape.Str(file.Hash)))),
		shape.Field("length", shape.Num(file.Length)),
	}

	if version {
		members = append(members, shape.Field("version", shape.Num(file.Version)))
	}

	return members
}

func head(fields Fields, kind string) []canon.Member {
	return []canon.Member{
		shape.Field("_type", shape.Str(kind)),
		shape.Field("spec_version", shape.Str("1.0")),
		shape.Field("version", shape.Num(fields.Version)),
	}
}

func expiry(fields Fields) canon.Member {
	return shape.Field("expires", shape.Str(time.Unix(fields.Expires, 0).UTC().Format(timeLayout)))
}

func named(name string, file File, version bool) canon.Member {
	return shape.Field(name, shape.Obj(fileValue(file, version)...))
}

func statusHeads(fields Fields) canon.Member {
	heads := append(fileValue(fields.Heads, false), shape.Field("custom", shape.Obj(
		shape.Field(
			"cosigned",
			shape.Num(fields.Cosigned),
		),
		shape.Field("prev", shape.Str(fields.Prev)),
		shape.Field("root", shape.Str(fields.Root)),
		shape.Field("size", shape.Num(fields.Size)),
	)))

	return shape.Field("heads.json", shape.Obj(heads...))
}

func signedValue(kind string, fields Fields) (canon.Value, bool) {
	switch kind {
	case kindTimestamp:
		return shape.Obj(append(head(fields, kind), expiry(fields),
			shape.Field("cosigned", shape.Num(fields.Cosigned)),
			shape.Field("root", shape.Num(fields.RootVersion)),
			shape.Field("meta", shape.Obj(named("snapshot.json", fields.Snapshot, true))))...), true
	case kindSnapshot:
		return shape.Obj(append(head(fields, kind), expiry(fields), shape.Field("meta", shape.Obj(
			named(
				"status.json",
				fields.Status,
				true,
			),
			named("targets.json", fields.Targets, true),
		)))...), true
	case kindStatus:
		return shape.Obj(
			append(head(fields, "targets"), expiry(fields), shape.Field("targets", shape.Obj(
				statusHeads(fields), named("notices.json", fields.Notices, false))))...), true
	case kindTargets:
		return shape.Obj(append(head(fields, kind), shape.Field("targets", shape.Obj(
			named(
				"sigstore-root.json",
				fields.Sigstore,
				false,
			),
			named("trust.json", fields.Trust, false),
		)))...), true
	}

	return canon.Value{}, false
}

func render(signed canon.Value, sig Signature) []byte {
	return shape.Encode(shape.Obj(
		shape.Field("signatures", shape.Arr(shape.Obj(
			shape.Field("keyid", shape.Str(sig.KeyID)),
			shape.Field("sig", shape.Str(canon.EncodeBase64(sig.Sig))),
		))),
		shape.Field("signed", signed),
	))
}

func Build(kind string, fields Fields, signers ...hybrid.Signer) ([]byte, error) {
	signed, ok := signedValue(kind, fields)
	if !ok || len(signers) != 1 {
		return nil, fault.BadRole
	}

	sig, err := hybrid.Sign(signers[0], hybrid.ContextTUF, shape.Encode(signed))
	if err != nil {
		return nil, err //nolint:wrapcheck // the signer's own fault
	}

	return render(signed, Signature{KeyID: signers[0].Public().ID(), Sig: sig}), nil
}

type reader struct{ ok bool }

func (r *reader) object(val canon.Value, keys ...string) shape.Object {
	obj, found := shape.Members(val, keys...)
	r.ok = r.ok && found

	return obj
}

func (r *reader) number(val canon.Value, low int64) int64 {
	number, found := shape.Number(val)
	r.ok = r.ok && found && number >= low

	return number
}

func (r *reader) text(val canon.Value) string {
	text, found := shape.Text(val)
	r.ok = r.ok && found

	return text
}

//nolint:revive // the flag picks the member set
func (r *reader) file(val canon.Value, version bool) File {
	keys := []string{"hashes", "length"}
	if version {
		keys = append(keys, "version")
	}

	obj := r.object(val, keys...)
	hashes := r.object(obj["hashes"], "sha256")
	file := File{Hash: r.text(hashes["sha256"]), Length: r.number(obj["length"], 0), Version: 0}

	if version {
		file.Version = r.number(obj["version"], 1)
	}

	r.ok = r.ok && hexHash.MatchString(file.Hash)

	return file
}

func (r *reader) expires(val canon.Value) int64 {
	text := r.text(val)
	when, err := time.Parse(timeLayout, text)
	r.ok = r.ok && err == nil && timeForm.MatchString(text) && when.UTC().Format(timeLayout) == text

	return when.Unix()
}

func (r *reader) extract(kind string, signed canon.Value) Fields {
	var fields Fields

	switch kind {
	case kindTimestamp:
		obj := r.object(
			signed,
			"_type",
			"cosigned",
			"expires",
			"meta",
			"root",
			"spec_version",
			"version",
		)
		meta := r.object(obj["meta"], "snapshot.json")
		fields.Cosigned = r.number(obj["cosigned"], 0)
		fields.RootVersion = r.number(obj["root"], 1)
		fields.Snapshot = r.file(meta["snapshot.json"], true)
		fields.Expires, fields.Version = r.expires(obj["expires"]), r.number(obj["version"], 1)
	case kindSnapshot:
		obj := r.object(signed, "_type", "expires", "meta", "spec_version", "version")
		meta := r.object(obj["meta"], "status.json", "targets.json")
		fields.Status, fields.Targets = r.file(
			meta["status.json"],
			true,
		), r.file(
			meta["targets.json"],
			true,
		)
		fields.Expires, fields.Version = r.expires(obj["expires"]), r.number(obj["version"], 1)
	case kindStatus:
		obj := r.object(signed, "_type", "expires", "spec_version", "targets", "version")
		targets := r.object(obj["targets"], "heads.json", "notices.json")
		heads := r.object(targets["heads.json"], "custom", "hashes", "length")
		custom := r.object(heads["custom"], "cosigned", "prev", "root", "size")
		fields.Heads = r.file(shape.Obj(canon.Member{Key: "hashes", Value: heads["hashes"]},
			canon.Member{Key: "length", Value: heads["length"]}), false)
		fields.Notices = r.file(targets["notices.json"], false)
		fields.Cosigned, fields.Size = r.number(custom["cosigned"], 0), r.number(custom["size"], 0)
		fields.Prev, fields.Root = r.text(custom["prev"]), r.text(custom["root"])
		_, rootOK := shape.Bytes(custom["root"], rootLen)
		r.ok = r.ok && rootOK && hashForm.MatchString(fields.Prev)
		fields.Expires, fields.Version = r.expires(obj["expires"]), r.number(obj["version"], 1)
	default:
		obj := r.object(signed, "_type", "spec_version", "targets", "version")
		targets := r.object(obj["targets"], "sigstore-root.json", "trust.json")
		fields.Sigstore, fields.Trust = r.file(
			targets["sigstore-root.json"],
			false,
		), r.file(
			targets["trust.json"],
			false,
		)
		fields.Version = r.number(obj["version"], 1)
	}

	return fields
}

//nolint:revive // the contract returns these four
func Parse(kind string, data []byte) (Fields, Signature, []byte, error) {
	var none Fields

	if _, ok := signedValue(kind, none); !ok {
		return none, Signature{}, nil, fault.BadRole
	}

	top, parsed := shape.Parse(data, maxRole)
	if !parsed {
		return none, Signature{}, nil, fault.BadRole
	}

	read := &reader{ok: true}
	obj := read.object(top, "signatures", "signed")
	sigs := obj["signatures"]
	read.ok = read.ok && sigs.Kind == canon.Array && len(sigs.Items) == 1
	entry := shape.Object{}

	if read.ok {
		entry = read.object(sigs.Items[0], "keyid", "sig")
	}

	sig := Signature{KeyID: read.text(entry["keyid"]), Sig: nil}
	raw, rawOK := shape.Bytes(entry["sig"], signatureLen)
	sig.Sig = raw
	fields := read.extract(kind, obj["signed"])

	signed, _ := signedValue(kind, fields)
	if !read.ok || !rawOK || !hexHash.MatchString(sig.KeyID) ||
		!bytes.Equal(render(signed, sig), data) {
		return none, Signature{}, nil, fault.BadRole
	}

	return fields, sig, shape.Encode(signed), nil
}
