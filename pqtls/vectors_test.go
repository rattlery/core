package pqtls_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	hybridName   = "mldsa65-ed25519"
	classical    = "classical"
	unmeasured   = "unmeasured"
	groupHybrid  = "X25519MLKEM768"
	measured     = "rtly audit --hops"
	edge         = "edge"
	configEdge   = "Config"
	configOther  = "ThirdParty"
	configNone   = "none"
	notCanon     = "NOT_CANONICAL"
	codeValue    = "VALUE"
	codeMissing  = "MISSING_FIELD"
	codeAlgo     = "ALGORITHM"
	fieldReason  = "reason"
	fieldContext = "context"
	fieldCheck   = "check"
	fieldConfig  = "config"
	fieldFrom    = "from"
	fieldHeld    = "held_by"
	fieldTo      = "to"
	kindHops     = "hops"
	kindKeys     = "keys"
	kindSigs     = "signatures"
	noCode       = "-"
	badAddress   = "bad_address"
	noAddress    = "no_address"
	yes          = "yes"
	maxPort      = 65535
	fieldName    = "name"
	fieldAlgo    = "algorithm"
	fieldExch    = "exchange"
	inventoryMD  = "inventory.md"
	maxText      = 200
	maxItems     = 200
	maxHost      = 253
	maxLabel     = 63
	contextCount = 8
	linkNear     = "the hub's link to the edge"
	linkFar      = "the edge"
	checkLink    = "edge link"
	checkConfig  = "pqtls.Config"
)

var (
	textForm  = regexp.MustCompile(`^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$`)
	nameForm  = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	labelForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	lastLabel = regexp.MustCompile(`^[a-z]`)
	auditLine = regexp.MustCompile(
		`^measured (0|[1-9][0-9]*) of (0|[1-9][0-9]*) at (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)` +
			` against inventory sha256:[0-9a-f]{64}$`,
	)
	ticked     = regexp.MustCompile("`([^`]+)`")
	tickedHost = regexp.MustCompile("`([a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:com|dev|net|org|io))`")
	looseHost  = regexp.MustCompile(
		`[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|dev|net|org|io|app|cloud|ch|de|sh|co|me|xyz)\b`,
	)
	ipv4      = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	ipv6      = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}`)
	localPath = regexp.MustCompile(`(?:^|[^A-Za-z])[A-Za-z]:[\\/]|\\\\|(?:^|[\s"'(])~?/[A-Za-z]`)
	roleSplit = regexp.MustCompile(`,\s*|\s+and\s+`)
	wordForm  = regexp.MustCompile(`[a-z][a-z0-9]*`)
)

func algorithms() []string { return []string{hybridName, classical} }

func exampleDomains() []string {
	return []string{"example.com", "example.net", "example.org"}
}

func spec() fs.FS {
	return os.DirFS("../spec")
}

func vectors() fs.FS {
	return os.DirFS("../testdata/pqtls")
}

func readFrom(tb testing.TB, fsys fs.FS, name string) []byte {
	tb.Helper()

	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		tb.Fatal(err)
	}

	return raw
}

func readFile(tb testing.TB, name string) []byte {
	tb.Helper()

	return readFrom(tb, vectors(), name)
}

func readSpec(tb testing.TB, name string) []byte {
	tb.Helper()

	return readFrom(tb, spec(), name)
}

func unticked(cell string) string {
	return strings.TrimSuffix(strings.TrimPrefix(cell, "`"), "`")
}

func table(tb testing.TB, name, header string) [][]string {
	tb.Helper()

	_, rest, found := strings.Cut(string(readSpec(tb, name)), "\n"+header+"\n")
	if !found {
		tb.Fatalf("%s has no table %s", name, header)
	}

	lines := strings.Split(rest, "\n")[1:]
	rows := make([][]string, 0, len(lines))

	for _, line := range lines {
		if !strings.HasPrefix(line, "| ") {
			break
		}

		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "| "), " |"), " | ")
		rows = append(rows, cells)
	}

	if len(rows) == 0 {
		tb.Fatalf("%s: table %s is empty", name, header)
	}

	return rows
}

func column(tb testing.TB, header string) []string {
	tb.Helper()

	rows := table(tb, inventoryMD, header)
	out := make([]string, 0, len(rows))

	for _, row := range rows {
		out = append(out, unticked(row[0]))
	}

	return out
}

func flags(tb testing.TB, header string) map[string]bool {
	tb.Helper()

	out := map[string]bool{}
	for _, row := range table(tb, inventoryMD, header) {
		out[unticked(row[0])] = row[1] == yes
	}

	return out
}

type tables struct {
	allowed  map[string][]string
	hostHeld map[string]string
	farHeld  map[string]string
	near     map[string]bool
	far      map[string]bool
	holders  []string
	configs  []string
	groups   []string
	contexts []string
}

func load(tb testing.TB) *tables {
	tb.Helper()

	found := &tables{
		allowed:  map[string][]string{},
		hostHeld: map[string]string{},
		farHeld:  map[string]string{},
		near:     flags(tb, "| Near end | Runs Go that we ship |"),
		far:      map[string]bool{},
		holders:  column(tb, "| held_by | Who holds the far end |"),
		configs:  column(tb, "| config | Used when |"),
		groups:   column(tb, groupHeader),
		contexts: slices.Sorted(maps.Keys(contexts(tb))),
	}

	for _, row := range table(tb, inventoryMD, "| check | Meaning | exchange allowed |") {
		for _, m := range ticked.FindAllStringSubmatch(row[2], -1) {
			found.allowed[unticked(row[0])] = append(found.allowed[unticked(row[0])], m[1])
		}
	}

	for _, row := range table(tb, inventoryMD, hostHeader) {
		found.hostHeld[unticked(row[0])] = unticked(row[1])
	}

	for _, row := range table(tb, inventoryMD, "| Far end | held_by | Measured |") {
		found.farHeld[unticked(row[0])] = unticked(row[1])
		found.far[unticked(row[0])] = row[2] == yes
	}

	return found
}

const (
	groupHeader = "| Name | Code point | `tls.CurveID` | Class | Config | ThirdParty | Probe |"
	hostHeader  = "| Host | held_by | Run by |"
)

func (t *tables) exchanges() []string {
	return append(slices.Clone(t.groups), classical, unmeasured)
}

func (t *tables) holder(far string) (string, bool) {
	if held, host := t.hostHeld[far]; host {
		return held, true
	}

	held, role := t.farHeld[far]

	return held, role
}

func (t *tables) farOK(far string) bool {
	_, known := t.holder(far)

	return known
}

func (t *tables) measurable(far string) bool {
	_, host := t.hostHeld[far]

	return host || t.far[far]
}

func (t *tables) nearOK(near string) bool {
	_, known := t.near[near]

	return known
}

func (t *tables) wantConfig(near, holder string) string {
	switch {
	case !t.near[near]:
		return configNone
	case holder == edge:
		return configEdge
	default:
		return configOther
	}
}

type hopView struct {
	check, config, exchange, from, held, far string
}

func (t *tables) checkOK(hop *hopView) bool {
	if !slices.Contains(t.allowed[hop.check], hop.exchange) ||
		(hop.check == measured) != t.measurable(hop.far) {
		return false
	}

	switch hop.check {
	case checkConfig:
		return hop.config == configEdge
	case checkLink:
		return hop.from == linkNear && hop.far == linkFar
	default:
		return true
	}
}

func (t *tables) endsOK(hop *hopView) bool {
	if holder, _ := t.holder(hop.far); holder != hop.held {
		return false
	}

	return hop.config == t.wantConfig(hop.from, hop.held)
}

type shape struct {
	required []string
	optional []string
	order    []string
}

func shapes() map[string]shape {
	return map[string]shape{
		kindHops: {
			required: []string{
				"carries", fieldCheck, fieldConfig, fieldExch, fieldFrom, fieldHeld, fieldTo,
			},
			optional: []string{fieldReason},
			order:    []string{fieldFrom, fieldTo},
		},
		kindKeys: {
			required: []string{fieldAlgo, "held", fieldName},
			optional: []string{fieldReason},
			order:    []string{fieldName},
		},
		kindSigs: {
			required: []string{fieldAlgo, "by", fieldCheck, "what"},
			optional: []string{fieldContext, fieldReason},
			order:    []string{"by", "what"},
		},
	}
}

type rule struct {
	ok   func(string) bool
	code string
}

func member(list []string) func(string) bool {
	return func(s string) bool { return slices.Contains(list, s) }
}

func (t *tables) rules() map[string]rule {
	return map[string]rule{
		fieldAlgo:   {code: codeAlgo, ok: member(algorithms())},
		fieldExch:   {code: codeAlgo, ok: member(t.exchanges())},
		fieldName:   {code: codeValue, ok: nameForm.MatchString},
		fieldHeld:   {code: codeValue, ok: member(t.holders)},
		fieldConfig: {code: codeValue, ok: member(t.configs)},
		fieldFrom:   {code: codeValue, ok: t.nearOK},
		fieldTo:     {code: codeValue, ok: t.farOK},
		"hops." + fieldCheck: {code: codeValue, ok: func(s string) bool {
			_, known := t.allowed[s]

			return known
		}},
	}
}

func textOK(s string) bool {
	return len(s) <= maxText && textForm.MatchString(s)
}

func underDomain(host string, domains []string) bool {
	for _, domain := range domains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}

	return false
}

func hostForm(host string) bool {
	labels := strings.Split(host, ".")

	last := labels[len(labels)-1]
	if len(host) > maxHost || len(labels) < 2 || !lastLabel.MatchString(last) ||
		slices.Contains([]string{"local", "localhost", "internal"}, last) {
		return false
	}

	for _, label := range labels {
		if len(label) > maxLabel || !labelForm.MatchString(label) {
			return false
		}
	}

	return true
}

func str(obj map[string]any, name string) string {
	text, isString := obj[name].(string)
	if !isString {
		return ""
	}

	return text
}

func sortedKeys(obj map[string]any) []string {
	return slices.Sorted(maps.Keys(obj))
}

type finder struct {
	known    *tables
	keyNames map[string]bool
	keyAlg   map[string]string
	listed   map[string]string
	out      []string
	keysBad  bool
}

func (f *finder) add(code string) {
	if !slices.Contains(f.out, code) {
		f.out = append(f.out, code)
	}
}

func findCodes(raw []byte, known *tables) []string {
	var doc any
	if bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) || json.Unmarshal(raw, &doc) != nil {
		return []string{notCanon}
	}

	run := &finder{
		known:    known,
		keyNames: nil,
		keyAlg:   map[string]string{},
		listed:   map[string]string{},
		out:      nil,
		keysBad:  false,
	}
	if !canonical(raw) {
		run.add(notCanon)
	}

	top, isObject := doc.(map[string]any)
	if !isObject {
		run.add("NOT_OBJECT")

		return run.out
	}

	run.top(top)

	return run.out
}

func (f *finder) top(top map[string]any) {
	format, present := top["format"]

	switch {
	case !present:
		f.add(codeMissing)
	case format != float64(1):
		f.add("FORMAT")
	default:
	}

	arrays := []string{kindHops, kindKeys, kindSigs}

	for _, name := range sortedKeys(top) {
		if name != "format" && !slices.Contains(arrays, name) {
			f.add("UNKNOWN_FIELD")
		}
	}

	for _, kind := range arrays {
		f.array(kind, top)
	}
}

func (f *finder) array(kind string, top map[string]any) {
	value, present := top[kind]
	if !present {
		f.add(codeMissing)

		return
	}

	list, isList := value.([]any)
	if !isList || len(list) == 0 || len(list) > maxItems {
		f.add(codeValue)

		return
	}

	if kind == kindKeys {
		f.keyNames = map[string]bool{}
	}

	var prev []string
	for _, entry := range list {
		prev = f.item(kind, entry, prev)
	}
}

func (f *finder) item(kind string, entry any, prev []string) []string {
	obj, isObject := entry.(map[string]any)
	if !isObject {
		f.add(codeValue)
		f.keysBad = f.keysBad || kind == kindKeys

		return nil
	}

	form := shapes()[kind]
	for _, name := range sortedKeys(obj) {
		if !slices.Contains(form.required, name) && !slices.Contains(form.optional, name) {
			f.add("UNKNOWN_FIELD")
		}
	}

	bad := map[string]bool{}
	for _, name := range form.required {
		f.field(kind, name, obj, bad)
	}

	if kind == kindKeys {
		f.learnKey(obj, bad)
	}

	f.classical(kind, obj, bad)
	f.match(kind, obj, bad)

	return f.order(form.order, obj, bad, prev)
}

func (f *finder) field(kind, name string, obj map[string]any, bad map[string]bool) {
	value, present := obj[name]
	text, isString := value.(string)

	var code string

	switch {
	case !present:
		code = codeMissing
	case !isString || !textOK(text):
		code = codeValue
	case name == "by":
		code = f.byRule(text)
	default:
		code = f.fieldRule(kind, name, text)
	}

	if code != "" {
		bad[name] = true

		f.add(code)
	}
}

func (f *finder) fieldRule(kind, name, text string) string {
	all := f.known.rules()

	found, known := all[kind+"."+name]
	if !known {
		found, known = all[name]
	}

	if !known || found.ok(text) {
		return ""
	}

	return found.code
}

func (f *finder) byRule(text string) string {
	if f.keyNames == nil || f.keysBad || f.keyNames[text] {
		return ""
	}

	return "BY"
}

func (f *finder) learnKey(obj map[string]any, bad map[string]bool) {
	if bad[fieldName] {
		f.keysBad = true

		return
	}

	name := str(obj, fieldName)
	f.keyNames[name] = true

	if !bad[fieldAlgo] {
		f.keyAlg[name] = str(obj, fieldAlgo)
	}
}

func kindField(kind string) [2]string {
	if kind == kindHops {
		return [2]string{fieldExch, groupHybrid}
	}

	return [2]string{fieldAlgo, hybridName}
}

func (f *finder) classical(kind string, obj map[string]any, bad map[string]bool) {
	marker := kindField(kind)
	field, hybrid := marker[0], marker[1]

	if bad[field] {
		return
	}

	isClassical := str(obj, field) != hybrid

	if kind == kindSigs {
		f.context(obj, str(obj, field))
	}

	reason, isString := obj[fieldReason].(string)
	_, present := obj[fieldReason]

	if (isClassical && (!isString || !textOK(reason))) || (!isClassical && present) {
		f.add("REASON")
	}
}

func (f *finder) context(obj map[string]any, algorithm string) {
	context, isString := obj[fieldContext].(string)
	_, present := obj[fieldContext]

	if algorithm != hybridName {
		if present {
			f.add("CONTEXT")
		}

		return
	}

	if !isString || !slices.Contains(f.known.contexts, context) {
		f.add("CONTEXT")
	}
}

func (f *finder) match(kind string, obj map[string]any, bad map[string]bool) {
	switch kind {
	case kindSigs:
		f.signatureAlgorithm(obj, bad)
	case kindHops:
		f.hopCheck(obj, bad)
	default:
	}
}

func (f *finder) signatureAlgorithm(obj map[string]any, bad map[string]bool) {
	if bad[fieldAlgo] || bad["by"] {
		return
	}

	if algorithm, known := f.keyAlg[str(obj, "by")]; known && algorithm != str(obj, fieldAlgo) {
		f.add(codeAlgo)
	}
}

func (f *finder) hopCheck(obj map[string]any, bad map[string]bool) {
	for _, name := range []string{fieldCheck, fieldConfig, fieldExch, fieldFrom, fieldHeld, fieldTo} {
		if bad[name] {
			return
		}
	}

	hop := hopView{
		check:    str(obj, fieldCheck),
		config:   str(obj, fieldConfig),
		exchange: str(obj, fieldExch),
		from:     str(obj, fieldFrom),
		held:     str(obj, fieldHeld),
		far:      str(obj, fieldTo),
	}

	if !f.known.checkOK(&hop) || !f.known.endsOK(&hop) || !f.agrees(&hop) {
		f.add("CHECK")
	}
}

func (f *finder) agrees(hop *hopView) bool {
	if hop.check != measured {
		return true
	}

	listed, seen := f.listed[hop.far]
	if !seen {
		f.listed[hop.far] = hop.exchange
	}

	return !seen || listed == hop.exchange
}

func (f *finder) order(
	fields []string,
	obj map[string]any,
	bad map[string]bool,
	prev []string,
) []string {
	cur := make([]string, 0, len(fields))

	for _, name := range fields {
		if bad[name] {
			return nil
		}

		cur = append(cur, str(obj, name))
	}

	if prev != nil && slices.Compare(prev, cur) >= 0 {
		f.add("ORDER")
	}

	return cur
}

type key struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
}

type signature struct {
	By      string `json:"by"`
	Context string `json:"context"`
}

type hop struct {
	To       string `json:"to"`
	Check    string `json:"check"`
	Exchange string `json:"exchange"`
}

type document struct {
	Keys       []key       `json:"keys"`
	Signatures []signature `json:"signatures"`
	Hops       []hop       `json:"hops"`
}

func tsv(tb testing.TB, name string, columns int) [][]string {
	tb.Helper()

	body, found := strings.CutSuffix(string(readFile(tb, name)), "\n")
	if !found {
		tb.Fatalf("%s has no final newline", name)
	}

	lines := strings.Split(body, "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "# source: ") ||
		!strings.HasPrefix(lines[1], "# columns: ") {
		tb.Fatalf("%s: missing the source and columns header", name)
	}

	rows := make([][]string, 0, len(lines))

	for _, line := range lines[2:] {
		cols := strings.Split(line, "\t")
		if len(cols) != columns {
			tb.Fatalf("%s: want %d columns, got %d in %q", name, columns, len(cols), line)
		}

		if cols[columns-1] == "" {
			tb.Errorf("%s: no note in %q", name, line)
		}

		rows = append(rows, cols)
	}

	return rows
}

func files(tb testing.TB, dir string) []string {
	tb.Helper()

	entries, err := fs.ReadDir(vectors(), dir)
	if err != nil {
		tb.Fatal(err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e.Name(), ".json"))
	}

	return names
}

func contexts(tb testing.TB) map[string][]string {
	tb.Helper()

	out := map[string][]string{}

	for _, row := range table(tb, "hybrid.md", "| Context | Used by | Over |") {
		name := unticked(row[0])
		for _, part := range roleSplit.Split(strings.ToLower(row[1]), -1) {
			role := strings.TrimPrefix(strings.TrimSpace(part), "the ")
			role = strings.TrimSuffix(strings.TrimSuffix(role, " keys"), " key")
			out[name] = append(out[name], role)
		}
	}

	return out
}

func decode(tb testing.TB) document {
	tb.Helper()

	var doc document

	err := json.Unmarshal(readSpec(tb, "inventory.json"), &doc)
	if err != nil {
		tb.Fatal(err)
	}

	return doc
}

func canonical(raw []byte) bool {
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}

	var out bytes.Buffer

	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)

	if enc.Encode(doc) != nil {
		return false
	}

	return bytes.Equal(bytes.TrimSuffix(out.Bytes(), []byte("\n")), raw)
}

func checkSpecHosts(tb testing.TB, known *tables) {
	tb.Helper()

	names, err := fs.Glob(spec(), "*.md")
	if err != nil || len(names) == 0 {
		tb.Fatal("no specs", err)
	}

	for _, name := range names {
		for _, m := range tickedHost.FindAllStringSubmatch(string(readSpec(tb, name)), -1) {
			if _, listed := known.hostHeld[m[1]]; !listed {
				tb.Errorf("%s names %s, which the hosts table does not hold", name, m[1])
			}
		}
	}
}

func checkRows(tb testing.TB, name string, rows, want [][]string) {
	tb.Helper()

	if len(rows) != len(want) {
		tb.Fatalf("%s has %d rows, the table %d", name, len(rows), len(want))
	}

	for i, row := range rows {
		if !slices.Equal(row[:len(want[i])], want[i]) {
			tb.Errorf("%s row %v differs from the table %v", name, row, want[i])
		}
	}
}

func untickedRows(rows [][]string, columns int) [][]string {
	out := make([][]string, 0, len(rows))

	for _, row := range rows {
		cells := make([]string, 0, columns)
		for _, cell := range row[:columns] {
			cells = append(cells, unticked(cell))
		}

		out = append(out, cells)
	}

	return out
}

func TestGroupVectors(t *testing.T) {
	t.Parallel()

	ids := map[string]tls.CurveID{
		groupHybrid: tls.X25519MLKEM768,
		"X25519":    tls.X25519,
		"P-256":     tls.CurveP256,
	}
	rows := tsv(t, "groups.tsv", 6)
	want := table(t, inventoryMD, groupHeader)

	for i := range want {
		want[i] = append(untickedRows(want[i:i+1], 2)[0], want[i][3:]...)
	}

	checkRows(t, "groups.tsv", rows, want)

	for _, row := range rows {
		if id, known := ids[row[0]]; !known || strconv.Itoa(int(id)) != row[1] {
			t.Errorf("%s: code point %s is not Go's", row[0], row[1])
		}
	}
}

func addressOK(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || (len(port) > 1 && port[0] == '0') {
		return false
	}

	n, err := strconv.Atoi(port)

	return err == nil && strings.Trim(port, "0123456789") == "" && n >= 1 && n <= maxPort
}

func TestAddressVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "address.tsv", 3) {
		if want := row[1] == "ok"; want != addressOK(row[0]) || (!want && row[1] != badAddress) {
			t.Errorf("%q: want %s", row[0], row[1])
		}
	}
}

func sourceAddress(source string) string {
	rest, found := strings.CutPrefix(source, "https://")
	if !found {
		return badAddress
	}

	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}

	host := strings.TrimSuffix(rest, ":443")
	if !hostForm(host) {
		return badAddress
	}

	return host + ":443"
}

func TestSourceVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "source.tsv", 3) {
		if got := sourceAddress(row[0]); got != row[1] {
			t.Errorf("%q: want %s, got %s", row[0], row[1], got)
		}
	}
}

func TestInventoryFile(t *testing.T) {
	t.Parallel()

	if codes := findCodes(readSpec(t, "inventory.json"), load(t)); len(codes) != 0 {
		t.Errorf("inventory.json: %v", codes)
	}
}

func TestValidVectors(t *testing.T) {
	t.Parallel()

	known := load(t)
	listed := map[string]bool{}

	for _, row := range tsv(t, "valid.tsv", 2) {
		listed[row[0]] = true

		if codes := findCodes(readFile(t, "valid/"+row[0]+".json"), known); len(codes) != 0 {
			t.Errorf("%s: %v", row[0], codes)
		}
	}

	for _, name := range files(t, "valid") {
		if !listed[name] {
			t.Errorf("valid/%s.json is not in valid.tsv", name)
		}
	}
}

func checkRefuseRow(tb testing.TB, row, specList []string, known *tables) {
	tb.Helper()

	codes := findCodes(readFile(tb, "refuse/"+row[0]+".json"), known)
	if len(codes) == 0 {
		tb.Errorf("%s: accepted", row[0])

		return
	}

	later := noCode
	if len(codes) > 1 {
		later = strings.Join(codes[1:], ",")
	}

	if codes[0] != row[1] || later != row[2] {
		tb.Errorf("%s: want %s then %s, got %v", row[0], row[1], row[2], codes)
	}

	for _, code := range codes {
		if !slices.Contains(specList, code) {
			tb.Errorf("%s: %s is not in the codes table", row[0], code)
		}
	}
}

func TestRefuseVectors(t *testing.T) {
	t.Parallel()

	specList := column(t, "| Code | Refused for |")
	known := load(t)
	used := map[string]bool{}
	listed := map[string]bool{}

	for _, row := range tsv(t, "refuse.tsv", 4) {
		listed[row[0]] = true
		used[row[1]] = true

		checkRefuseRow(t, row, specList, known)
	}

	for _, code := range specList {
		if !used[code] {
			t.Errorf("no refuse vector for %s", code)
		}
	}

	for _, name := range files(t, "refuse") {
		if !listed[name] {
			t.Errorf("refuse/%s.json is not in refuse.tsv", name)
		}
	}
}

func allowedIP(candidate string) bool {
	addr, err := netip.ParseAddr(strings.Trim(candidate, "[]"))
	if err != nil {
		return true
	}

	for _, prefix := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		if netip.MustParsePrefix(prefix).Contains(addr) {
			return true
		}
	}

	return addr.IsLoopback()
}

type scanner struct {
	hosts map[string]string
}

func scanText(tb testing.TB, name, text string) {
	tb.Helper()

	if localPath.MatchString(text) {
		tb.Errorf("%s holds a local path near %q", name, localPath.FindString(text))
	}

	for _, candidate := range append(ipv4.FindAllString(text, -1), ipv6.FindAllString(text, -1)...) {
		if !allowedIP(candidate) {
			tb.Errorf("%s holds the address %s", name, candidate)
		}
	}
}

func (s scanner) hostNames(tb testing.TB, name, text string) {
	tb.Helper()

	for _, host := range looseHost.FindAllString(text, -1) {
		if _, listed := s.hosts[host]; !listed && !underDomain(host, exampleDomains()) {
			tb.Errorf("%s names the host %s", name, host)
		}
	}
}

func jsonStrings(value any, out *[]string) {
	switch typed := value.(type) {
	case string:
		*out = append(*out, typed)
	case []any:
		for _, entry := range typed {
			jsonStrings(entry, out)
		}
	case map[string]any:
		for name, entry := range typed {
			if name != fieldContext {
				jsonStrings(entry, out)
			}
		}
	default:
	}
}

func TestInventoryPublic(t *testing.T) {
	t.Parallel()

	raw := readSpec(t, "inventory.json")
	specText := string(readSpec(t, inventoryMD))
	scan := scanner{hosts: load(t).hostHeld}
	scanText(t, "inventory.json", string(raw))
	scan.hostNames(t, "inventory.json", string(raw))
	scanText(t, inventoryMD, specText)
	scan.hostNames(t, inventoryMD, specText)

	var doc any

	err := json.Unmarshal(raw, &doc)
	if err != nil {
		t.Fatal(err)
	}

	var texts []string

	jsonStrings(doc, &texts)

	for _, text := range texts {
		if strings.ContainsAny(text, "/\\") {
			t.Errorf("inventory.json holds a path in %q", text)
		}
	}

	err = fs.WalkDir(vectors(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}

		text := string(readFile(t, name))
		scanText(t, name, text)

		if !strings.HasPrefix(name, "refuse") {
			scan.hostNames(t, name, text)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func allowedWords() map[string]bool {
	allowed := map[string]bool{}
	for word := range strings.FieldsSeq(`
		a account action address addresses advisory after agree ahead algorithms alone an analytics and
		answer any api are as asks assets at audit auditors authorities authority back before behind
		beside binary boot browser build builder bundle but by bytes ca call calls can cancel cannot
		carries certificate certificates change check checkpoint checkpoints checks checksums ci claim
		classical client cloud code com config cookie cosignature covers current data delay dev device
		dials disk dns docs does downloads each ed25519 edge entries entry events every evidence
		exchanged fail fails falls false fetch file files first flow follow for forge forged from fulcio
		github githubusercontent gives go grant group groups happened hash hashes hop hops host hub
		hurry hybrid identity image in included inside install is issuance issues it its job json key
		keys kind label labels laptop launch leads link log login machine made makes measure measured
		mirror mldsa65 name names needs network never no none not nothing numbers of offered offers
		offline on once one only operator or order ours out outside own owner packages page panel pinned
		pins pki pqtls presigned prove proves provider public publish publisher publishers queue rather
		rattlery re read reader reads rebuild receipts record redirect refuse rekor release rented
		request reserved resolver result revoked role roles root rtly run s selects server servers
		serves service session set sets settings sign signature signed signer signing signs sigstore
		site snapshot so source staged staging stand standards starts statement statements stats status
		store such takedown targets than that the their then they thirdparty threshold through tiles
		time timestamp tls to token toolchain transfer transparency transport tree trust trusted tuf two
		unmeasured upgrade v1 verify visitor wait wants web what whatever when which who with without
		witness word workflow write written x25519 x25519mlkem768 yet
	`) {
		allowed[word] = true
	}

	return allowed
}

func TestInventoryWords(t *testing.T) {
	t.Parallel()

	var doc any

	err := json.Unmarshal(readSpec(t, "inventory.json"), &doc)
	if err != nil {
		t.Fatal(err)
	}

	var texts []string

	jsonStrings(doc, &texts)

	allowed := allowedWords()

	for _, text := range texts {
		for _, word := range wordForm.FindAllString(strings.ToLower(text), -1) {
			if !allowed[word] {
				t.Errorf(
					"inventory.json uses the word %q, which is not on the list of public words",
					word,
				)
			}
		}
	}
}

func TestInventoryContexts(t *testing.T) {
	t.Parallel()

	doc := decode(t)
	byContext := contexts(t)
	used := map[string]bool{}

	if len(byContext) != contextCount {
		t.Errorf("hybrid.md lists %d contexts, format 1 knows %d", len(byContext), contextCount)
	}

	for _, sig := range doc.Signatures {
		if sig.Context == "" {
			continue
		}

		used[sig.Context] = true

		if !slices.Contains(byContext[sig.Context], sig.By) {
			t.Errorf("hybrid.md does not list the %s key for %s", sig.By, sig.Context)
		}
	}

	for context := range byContext {
		if !used[context] {
			t.Errorf("no signature uses %s", context)
		}
	}
}

func TestInventoryKeys(t *testing.T) {
	t.Parallel()

	doc := decode(t)
	named := map[string]bool{}

	for _, roles := range contexts(t) {
		for _, role := range roles {
			named[role] = true
		}
	}

	ours := map[string]bool{}
	signers := map[string]bool{}

	for _, sig := range doc.Signatures {
		signers[sig.By] = true
	}

	for _, entry := range doc.Keys {
		if entry.Algorithm == hybridName {
			ours[entry.Name] = true
		}

		if !signers[entry.Name] {
			t.Errorf("the %s key signs nothing", entry.Name)
		}
	}

	if !maps.Equal(named, ours) {
		t.Errorf(
			"hybrid keys %v, hybrid.md names %v",
			slices.Sorted(maps.Keys(ours)),
			slices.Sorted(maps.Keys(named)),
		)
	}
}

func TestInventoryHosts(t *testing.T) {
	t.Parallel()

	known := load(t)
	inFile := map[string]bool{}

	for _, row := range table(t, inventoryMD, hostHeader) {
		host, holder := unticked(row[0]), unticked(row[1])
		if !hostForm(host) || !slices.Contains(known.holders, holder) {
			t.Errorf("hosts table: %s held by %s", host, holder)
		}

		if (holder == edge) != strings.HasSuffix(row[2], "behind the edge") {
			t.Errorf("hosts table: %s is held by %s and run by %s", host, holder, row[2])
		}
	}

	for _, holder := range known.farHeld {
		if !slices.Contains(known.holders, holder) {
			t.Errorf("far ends table: a holder %s outside the list", holder)
		}
	}

	for _, item := range decode(t).Hops {
		if _, host := known.hostHeld[item.To]; host {
			inFile[item.To] = true
		}
	}

	table := slices.Sorted(maps.Keys(known.hostHeld))
	hops := slices.Sorted(maps.Keys(inFile))

	if !slices.Equal(table, hops) {
		t.Errorf("hosts table %v, hops %v", table, hops)
	}

	checkSpecHosts(t, known)
}

func compareItem(known *tables, listed, outcome string, probeErrors []string) string {
	switch {
	case outcome == noAddress:
		return "hops_unmeasured"
	case slices.Contains(probeErrors, outcome):
		return "probe_failed"
	case !slices.Contains(known.groups, outcome):
		return "unknown outcome " + outcome
	case outcome == listed:
		return noCode
	default:
		return "hops_changed"
	}
}

func TestCompareVectors(t *testing.T) {
	t.Parallel()

	known := load(t)
	probeErrors := column(t, "| Error | When |")
	servers := map[string]string{}
	seen := map[string]bool{}

	for _, row := range table(t, inventoryMD, "| Server | What the test runs | Outcome |") {
		servers[unticked(row[0])] = unticked(row[2])
	}

	for _, row := range tsv(t, "compare.tsv", 5) {
		listed, server, outcome := row[0], row[1], row[2]
		seen[server] = true

		if !slices.Contains(known.groups, listed) && listed != unmeasured {
			t.Errorf("%v: an exchange the audit never compares", row)
		}

		if want, known := servers[server]; !known || want != outcome {
			t.Errorf("%v: the server %s gives %q", row, server, want)
		}

		if want := compareItem(known, listed, outcome, probeErrors); row[3] != want {
			t.Errorf("%v: want %s", row, want)
		}
	}

	for server := range servers {
		if !seen[server] {
			t.Errorf("compare.tsv has no row for the server %s", server)
		}
	}
}

func TestDeadlineVectors(t *testing.T) {
	t.Parallel()

	probeErrors := column(t, "| Error | When |")
	want := untickedRows(table(t, inventoryMD, "| Where the context ended | Error |"), 2)
	rows := tsv(t, "deadline.tsv", 3)

	checkRows(t, "deadline.tsv", rows, want)

	for _, row := range rows {
		if !slices.Contains(probeErrors, row[1]) {
			t.Errorf("%v: not a probe error", row)
		}
	}
}

func TestAuditVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "audit.tsv", 3) {
		if want := row[1] == "ok"; want != auditOK(row[0]) || (!want && row[1] != "bad") {
			t.Errorf("%q: want %s", row[0], row[1])
		}
	}
}

func auditOK(line string) bool {
	match := auditLine.FindStringSubmatch(line)
	if match == nil {
		return false
	}

	done, errDone := strconv.Atoi(match[1])
	total, errTotal := strconv.Atoi(match[2])
	_, errTime := time.Parse("2006-01-02T15:04:05Z", match[3])

	return errDone == nil && errTotal == nil && errTime == nil && done <= total
}

func TestConstantsVectors(t *testing.T) {
	t.Parallel()

	rows := tsv(t, "constants.tsv", 2)
	want := untickedRows(table(t, inventoryMD, "| Name | Value |"), 2)

	checkRows(t, "constants.tsv", rows, want)

	ours := map[string]string{
		"MAX_INVENTORY_TEXT":  strconv.Itoa(maxText),
		"MAX_INVENTORY_ITEMS": strconv.Itoa(maxItems),
	}

	for _, row := range rows {
		if value, used := ours[row[0]]; used && value != row[1] {
			t.Errorf("%s is %s here, %s in the spec", row[0], value, row[1])
		}
	}
}
