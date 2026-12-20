package accept

import (
	"bytes"
	"errors"
	"slices"
	"strconv"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
)

const factMembers = 8

var errInput = errors.New("accept: bad input")

func factKeys() []string {
	return []string{
		"evidence", "format", "labels", "licences", "lowest", "publisher", "rechecked", "refuse",
	}
}

func factKinds() []canon.Kind {
	return []canon.Kind{
		canon.String, canon.Number, canon.Array, canon.String,
		canon.String, canon.String, canon.Bool, canon.Array,
	}
}

func node(kind canon.Kind) canon.Value {
	return canon.Value{Kind: kind, Members: nil, Items: nil, Text: "", Flag: false, Number: 0}
}

func text(value string) canon.Value {
	out := node(canon.String)
	out.Text = value

	return out
}

func list(values []string) canon.Value {
	out := node(canon.Array)

	for _, value := range values {
		out.Items = append(out.Items, text(value))
	}

	return out
}

func number(value uint64) canon.Value {
	out := node(canon.Number)
	out.Number = value

	return out
}

func flag(value bool) canon.Value {
	out := node(canon.Bool)
	out.Flag = value

	return out
}

func EncodeInput(data []byte, facts Facts, policy Policy) ([]byte, error) {
	if !factsOK(facts) || !policyOK(policy) {
		return nil, errInvalid
	}

	values := []canon.Value{
		text(facts.Evidence), number(1), list(facts.Labels),
		text(manifest.LicencesDigest()), text(string(policy.Lowest)), text(policy.Publisher),
		flag(facts.Rechecked), list(policy.Refuse),
	}
	members := make([]canon.Member, 0, factMembers)

	for i, key := range factKeys() {
		members = append(members, canon.Member{Key: key, Value: values[i]})
	}

	object := node(canon.Object)
	object.Members = members

	line, err := canon.Encode(object, maxFactsLine)
	if err != nil {
		return nil, errors.Join(errInput, err)
	}

	sent := data[:min(len(data), maxCount)]

	return slices.Concat(line, []byte("\n"+strconv.Itoa(len(sent))+"\n"), sent), nil
}

//nolint:revive,nonamedreturns // the contract has four named results
func DecodeInput(input []byte) (data []byte, facts Facts, policy Policy, err error) {
	line, rest, found := bytes.Cut(input, []byte{'\n'})
	if !found || len(line) > maxFactsLine {
		return nil, facts, policy, errInput
	}

	members, ok := factMembersOf(line)
	if !ok {
		return nil, facts, policy, errInput
	}

	labels, labelsOK := texts(&members[2].Value)
	refuse, refuseOK := texts(&members[7].Value)
	read := Facts{Evidence: members[0].Value.Text, Rechecked: members[6].Value.Flag, Labels: labels}
	rule := Policy{
		Lowest:    Tier(members[4].Value.Text),
		Publisher: members[5].Value.Text,
		Refuse:    refuse,
	}

	body, framed := manifestOf(rest)
	if !labelsOK || !refuseOK || !factsOK(read) || !policyOK(rule) || !framed {
		return nil, facts, policy, errInput
	}

	return body, read, rule, nil
}

func manifestOf(rest []byte) ([]byte, bool) {
	count, body, found := bytes.Cut(rest, []byte{'\n'})
	size, err := strconv.Atoi(string(count))

	return body, found && err == nil && strconv.Itoa(size) == string(count) &&
		size <= maxCount && size == len(body)
}

func factMembersOf(line []byte) ([]canon.Member, bool) {
	val, err := canon.Parse(line, maxFactsLine)
	if err != nil || val.Kind != canon.Object || len(val.Members) != factMembers {
		return nil, false
	}

	kinds := factKinds()

	for i, key := range factKeys() {
		if val.Members[i].Key != key || val.Members[i].Value.Kind != kinds[i] {
			return nil, false
		}
	}

	ok := val.Members[1].Value.Number == 1 && val.Members[3].Value.Text == manifest.LicencesDigest()

	return val.Members, ok
}

func texts(val *canon.Value) ([]string, bool) {
	var out []string

	for _, item := range val.Items {
		if item.Kind != canon.String {
			return nil, false
		}

		out = append(out, item.Text)
	}

	return out, true
}
