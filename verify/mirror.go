package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"path"
	"strings"
)

type Reply struct {
	Body   []byte
	Status int
}

type Mirror interface {
	Get(file string) Reply
}

type Mirrors []Mirror

type answer uint8

const (
	answerFile answer = iota + 1
	answerMissing
	answerFault
)

func nameHash(file string) string {
	if !strings.Contains(file, "sha256/") || strings.Contains(file, "/tombstone/") {
		return ""
	}

	return path.Base(file)
}

func judge(reply Reply, want string) answer {
	switch {
	case reply.Status == http.StatusNotFound:
		return answerMissing
	case reply.Status != http.StatusOK:
		return answerFault
	case want != "":
		sum := sha256.Sum256(reply.Body)
		if hex.EncodeToString(sum[:]) != want {
			return answerFault
		}
	default:
	}

	return answerFile
}

func (m Mirrors) File(file string) ([]byte, error) {
	want := nameHash(file)
	missing := 0

	order := make([]Mirror, 0, len(m)+1)
	order = append(order, m...)

	if len(m) > 0 {
		order = append(order, m[0])
	}

	for position, mirror := range order {
		reply := mirror.Get(file)

		verdict := judge(reply, want)
		if verdict == answerFile {
			return reply.Body, nil
		}

		if verdict == answerMissing && position < len(m) {
			missing++
		}
	}

	if missing == len(m) && len(m) > 0 {
		return nil, ErrNotFound
	}

	return nil, ErrUnavailable
}

type Header struct {
	CacheControl string
	ContentType  string
	Disposition  string
	Policy       string
}

func fixedPath(file string) bool {
	if strings.HasPrefix(file, "cache/") {
		return false
	}

	return strings.Contains(file, "sha256/") || strings.HasPrefix(file, "key/")
}

func headerOf(file string) Header {
	out := Header{
		CacheControl: "public, max-age=60",
		ContentType:  "application/octet-stream",
		Disposition:  "",
		Policy:       "",
	}

	if fixedPath(file) {
		out.CacheControl = "public, max-age=86400"
	}

	switch {
	case strings.HasPrefix(file, "blob/"):
		out.Disposition = "attachment"
		out.Policy = "default-src 'none'; sandbox"
	case file == "log/checkpoint" || file == "log/seal":
		out.ContentType = "text/plain; charset=utf-8"
	case strings.HasSuffix(file, ".json"):
		out.ContentType = "application/json"
	default:
	}

	return out
}

func Headers(file string, status int) Header {
	switch status {
	case http.StatusOK:
		return headerOf(file)
	case http.StatusNotFound:
		out := Header{CacheControl: "no-store", ContentType: "", Disposition: "", Policy: ""}
		if fixedPath(file) {
			out.CacheControl = "public, max-age=10"
		}

		return out
	default:
		return Header{CacheControl: "no-store", ContentType: "", Disposition: "", Policy: ""}
	}
}
