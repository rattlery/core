// Package cratejobs says which Rattle packages do a job that a Rust crate does.
package cratejobs

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A line is the crates, then the jobs, which may be none. A job is words that a package must all have as its name
// or keywords, =word must be its name, owner/name is one package on GitHub and -owner/name is
// none. Lines for TLS, keys and passwords name packages only: a wrong offer there does harm.
const table = `
serde serde-derive:
sha1 sha-1 sha1-smol: =sha1
sha2: =sha256, sha256, =sha512, sha512
sha256: =sha256, sha256
sha3: segments-rs/keccak, safdafang/rattle-crypto
tiny-keccak: =keccak, keccak
blake3: blake3
blake2: =blake2
md5 md-5: =md5
hmac: segments-rs/sha256, segments-rs/sha512, jtrefry/rattle-framework-crypto, papaonlegs/rattle-crypto
hkdf: segments-rs/sha256, segments-rs/sha512
pbkdf2: segments-rs/pbkdf, jtrefry/rattle-framework-crypto
argon2 rust-argon2: backendcat/passhash
scrypt: backendcat/passhash
siphasher: =siphash
ed25519 ed25519-dalek ed25519-compact: segments-rs/ed25519, safdafang/rattle-crypto
x25519-dalek: segments-rs/x25519, safdafang/rattle-crypto
x448: segments-rs/x448
ed448-goldilocks: segments-rs/ed448
des: segments-rs/des
p256: segments-rs/p256, jtrefry/rattle-framework-crypto
p384: segments-rs/p384
p521: segments-rs/p521
ecdsa: segments-rs/ecdsa
rsa: segments-rs/rsa
dsa: segments-rs/dsa
sm2: segments-rs/sm2
sm3: =sm3
sm4: segments-rs/sm4
aes aes-gcm: segments-rs/aes
chacha20poly1305: safdafang/rattle-crypto
camellia: segments-rs/camellia
aria: segments-rs/aria
ml-kem: safdafang/rattle-crypto
ml-dsa: segments-rs/mldsa
ring aws-lc-rs: safdafang/rattle-crypto, jtrefry/rattle-framework-crypto
crc crc-fast: rattlery/crc32, rattlery/crc16
crc32fast: =crc32
crc32c: rattlery/crc32
adler adler2 adler32 simd-adler32: =adler32
xxhash-rust twox-hash: =xxhash, =xxh64
fnv: =fnv
murmur3: =murmur3
base64 base64ct base64-simd: =base64, base64, -segments-rs/base64
base32: =base32, base32
data-encoding: =base64, =base32, =hex, -segments-rs/base64
hex const-hex faster-hex: =hex, hex encoding
percent-encoding urlencoding: =percent-encoding
url: =url-parts, =client-url, =url
leb128: =varint, varint
integer-encoding unsigned-varint: =varint
serde-json simd-json sonic-rs json: =json, json-parser, json parser
serde-yaml serde-yml serde-yaml-ng yaml-rust yaml-rust2 saphyr serde-saphyr: =yaml
toml toml-edit toml-parser toml-writer: =toml, toml
csv csv-core: =csv, csv-parser
ini rust-ini configparser: =ini
protobuf prost: protobuf
thrift: =thrift-wire
x509-parser x509-cert: safdafang/rattle-x509
der: =der
pem rustls-pemfile: =pem
pkcs8: =pkcs8
flate2: =gzip, gzip, =deflate, deflate, =deflater, =inflater
libflate: =gzip, =deflate, =deflater, =inflater
deflate: =deflater, deflate
miniz-oxide: =inflater, =deflater, =deflate
zstd zstd-safe ruzstd: =zstd, zstd
snap: =snappy, snappy
lz4 lz4-flex: =lz4, lz4, =lz4-block
brotli brotli-decompressor: =brotli
bzip2: =bzip2
lzma-rs: =lzma
tar: =tar
regex regex-lite: =regex, regex
glob globset: =glob
semver: =semver, semver
uuid: =uuid
memchr: =memchr, =byte-search
simdutf8: =utf8, utf8
chrono time jiff: =date, calendar date, =civil-time, =time
chrono-tz: =time-zone
humantime: =duration, duration parser
humansize bytesize byte-unit: =human-size
heck convert-case inflector: =case-convert
strsim levenshtein: =levenshtein, edit-distance
slug slugify: =slug
clap lexopt pico-args argh structopt getopts bpaf: =args, argument-parser, command-line-parser
nom winnow chumsky combine: parser-combinators
fixedbitset: =bitset, bitset
bit-set: =bit-set, =bitset
roaring: =roaringbitmap
ringbuffer ringbuf: =ring-buffer
union-find disjoint-sets: =union-find
priority-queue: =binary-heap, priority-queue
pathfinding: =shortest-path, shortest-paths
num-bigint ibig dashu: bigint
reed-solomon reed-solomon-erasure: reed-solomon
qrcode: qr-code
luhn: =luhn
ipnet ipnetwork: =ipv4
tokio async-std smol: async-runtime, =async
axum actix-web warp rocket: http-server
hyper: =http, http-server, http-client
httparse: http-parser, =http
reqwest ureq: http-client
h2: =h2
tonic: grpc
tungstenite tokio-tungstenite: =websocket
rustls native-tls: danieljohnmorris/rattle-tls
hickory-resolver trust-dns-resolver: =dnsclient, =dns
hickory-proto trust-dns-proto: =dns, =dnswire
hickory-server: =authd
tokio-postgres: =postgres, =fang postgresql, postgresql database-client
postgres sqlx: =postgres, postgresql database-client
rumqttc paho-mqtt: =mqtt
teloxide frankenstein: =telegram
age: backendcat/vintage
lettre: =email
pcap-file pcap-parser: =pcap
evtx: =evtx
image: =image
similar diff dissimilar imara-diff: =diff, diff
`

// A package that says this about itself is no answer.
var notForUse = regexp.MustCompile(`(?i)\bresearch\b|\bnot for (real|production)\b`)

// shown is how many packages one crate is offered at most.
const shown = 3

// Package is a row of the package list. Its address is host/owner/name.
type Package struct {
	Created     time.Time
	Address     string
	Description string
	Keywords    []string
	Downloads   int64
	Deprecated  bool
}

// Offer is one package of the list, with what a user must know before taking it.
type Offer struct {
	Note  string
	Index int
}

// Name is the spelling under which the table holds a crate.
func Name(typed string) string {
	return strings.ToLower(strings.ReplaceAll(typed, "_", "-"))
}

// Known says whether the table holds the crate.
func Known(crate string) bool {
	_, known := jobsOf(Name(crate))

	return known
}

// Offers picks the packages of list that do the job of crate, the best first.
func Offers(crate string, list []Package) []Offer {
	wanted, _ := jobsOf(Name(crate))
	if wanted == "" {
		return nil
	}

	type found struct{ index, fit int }

	var all []found

	for i := range list {
		if fit := fitOf(wanted, &list[i]); fit > 0 && !list[i].Deprecated {
			all = append(all, found{index: i, fit: fit})
		}
	}

	slices.SortFunc(all, func(left, right found) int {
		one, other := &list[left.index], &list[right.index]

		return cmp.Or(
			cmp.Compare(right.fit, left.fit),
			cmp.Compare(other.Downloads, one.Downloads),
			one.Created.Compare(other.Created),
			cmp.Compare(one.Address, other.Address),
		)
	})

	var offers []Offer

	for _, best := range all[:min(len(all), shown)] {
		offers = append(offers, Offer{Index: best.index, Note: caveat(list[best.index].Address)})
	}

	return offers
}

func jobsOf(name string) (string, bool) {
	for line := range strings.SplitSeq(table, "\n") {
		crates, wanted, found := strings.Cut(line, ":")
		if found && slices.Contains(strings.Fields(crates), name) {
			return strings.TrimSpace(wanted), true
		}
	}

	return "", false
}

const onGitHub = "github.com/"

func caveat(address string) string {
	switch address {
	case onGitHub + "jtrefry/rattle-framework-http":
		return "No HTTPS: its client calls http:// addresses only."
	case onGitHub + "jtrefry/rattle-framework-postgres", onGitHub + "dmattp/rattle-mqtt":
		return "No TLS."
	case onGitHub + "segments-rs/des":
		return "It only decrypts Triple DES, for reading old files."
	case onGitHub + "jtrefry/rattle-framework-websocket":
		return "Server side only: it answers a WebSocket and cannot open one."
	case onGitHub + "venius24/rattle-telegram":
		return "No HTTPS of its own: it needs a TLS tunnel."
	default:
		return ""
	}
}

// 0 is not at all, and a package that the table names comes before one that fits by its words.
func fitOf(wanted string, pkg *Package) int {
	if notForUse.MatchString(pkg.Description) {
		return 0
	}

	name := strings.ToLower(pkg.Address[strings.LastIndexByte(pkg.Address, '/')+1:])
	short := strings.TrimPrefix(strings.TrimPrefix(name, "rattle-framework-"), "rattle-")
	best := 0

	for job := range strings.SplitSeq(wanted, ", ") {
		switch {
		case strings.HasPrefix(job, "-"):
			if pkg.Address == onGitHub+job[1:] {
				return 0
			}
		case strings.Contains(job, "/"):
			if pkg.Address == onGitHub+job {
				best = fitNamed
			}
		case fitsWords(job, name, short, pkg.Keywords):
			best = max(best, fitWords)
		default:
		}
	}

	return best
}

func fitsWords(job, name, short string, keywords []string) bool {
	for word := range strings.FieldsSeq(job) {
		bare, named := strings.CutPrefix(word, "=")
		if name != bare && short != bare && (named || !slices.Contains(keywords, bare)) {
			return false
		}
	}

	return true
}

const (
	fitWords = iota + 1
	fitNamed
)
