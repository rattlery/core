package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rattlery/core/cargolist"
)

const (
	maxEntry  = 256 << 10
	maxAnswer = 4 << 20
	atOnce    = 8
	seeds     = "https://github.com/rattlery/seeds"
)

var (
	errStatus     = errors.New("cargolist: the host answers with an error")
	errLarge      = errors.New("cargolist: the answer is too large")
	errCheckpoint = errors.New("cargolist: the checkpoint has no size")
)

type source struct {
	files, api, cache string
}

func get(ctx context.Context, address string, most int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("cargolist: %w", err)
	}

	request.Header.Set("User-Agent", "cargolist")

	client := &http.Client{Timeout: time.Minute, Transport: nil, CheckRedirect: nil, Jar: nil}

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("cargolist: %w", err)
	}

	defer func() { _ = response.Body.Close() }() //nolint:errcheck // nothing to do for a body that was read

	if response.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("cargolist: %s: %w", address, fs.ErrNotExist)
	}

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s: %s", errStatus, address, response.Status)
	}

	data, err := io.ReadAll(io.LimitReader(response.Body, int64(most)+1))
	if err != nil {
		return nil, fmt.Errorf("cargolist: %s: %w", address, err)
	}

	if len(data) > most {
		return nil, fmt.Errorf("%w: %s", errLarge, address)
	}

	return data, nil
}

func (s *source) kept(ctx context.Context, name string, most int) ([]byte, error) {
	if s.cache == "" {
		return get(ctx, s.files+name, most)
	}

	file := filepath.Join(s.cache, filepath.FromSlash(name))

	data, err := os.ReadFile(filepath.Clean(file))
	if err == nil && len(data) <= most {
		return data, nil
	}

	data, err = get(ctx, s.files+name, most)
	if err != nil {
		return nil, err
	}

	err = os.MkdirAll(filepath.Dir(file), perFolder)
	if err == nil {
		err = os.WriteFile(file, data, perFile)
	}

	if err != nil {
		return nil, fmt.Errorf("cargolist: %w", err)
	}

	return data, nil
}

func (s *source) archive(ctx context.Context, sha256 string) ([]byte, error) {
	if strings.HasPrefix(sha256, ourMark) {
		return nil, errOurs
	}

	data, err := s.kept(ctx, path.Join("a", url.PathEscape(sha256)), cargolist.MaxArchive)
	if errors.Is(err, errLarge) {
		return nil, cargolist.ErrTooLarge
	}

	return data, err
}

func (s *source) entry(ctx context.Context, number int) ([]byte, error) {
	return s.kept(ctx, "log/entries/"+strconv.Itoa(number), maxEntry)
}

// Names from before full names have no host.
func fullName(name string) string {
	if strings.Count(name, "/") == 1 {
		return "github.com/" + name
	}

	return name
}

func (s *source) size(ctx context.Context) (int, error) {
	data, err := get(ctx, s.files+"log/checkpoint", maxEntry)
	if err != nil {
		return 0, err
	}

	lines := strings.Split(string(data), "\n")
	if len(lines) < 2 { //nolint:mnd // the size is the second line
		return 0, errCheckpoint
	}

	size, err := strconv.Atoi(lines[1])
	if err != nil || size < 0 {
		return 0, errCheckpoint
	}

	return size, nil
}

func (s *source) names(ctx context.Context) ([]string, error) {
	size, err := s.size(ctx)
	if err != nil {
		return nil, err
	}

	published := make([]string, size)
	failed := make([]error, size)
	slots := make(chan struct{}, atOnce)

	var group sync.WaitGroup

	for number := range size {
		slots <- struct{}{}

		group.Go(func() {
			defer func() { <-slots }()

			published[number], failed[number] = s.published(ctx, number)
		})
	}

	group.Wait()

	var names []string

	seen := map[string]bool{"": true}

	for _, name := range published {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}

	return names, errors.Join(failed...)
}

func (s *source) published(ctx context.Context, number int) (string, error) {
	data, err := s.entry(ctx, number)
	if err != nil {
		return "", err
	}

	var entry struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	}

	err = json.NewDecoder(bytes.NewReader(data)).Decode(&entry)
	if err != nil {
		return "", fmt.Errorf("cargolist: log entry %d: %w", number, err)
	}

	if entry.Kind != "publish" {
		return "", nil
	}

	return fullName(entry.Name), nil
}

func escaped(name string) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}

	return strings.Join(parts, "/")
}

func (s *source) repository(ctx context.Context, name string) (string, error) {
	data, err := get(ctx, s.api+"v0/address?at="+url.QueryEscape(name), maxAnswer)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}

	if err != nil {
		return "", err
	}

	var answer struct {
		Repository string `json:"repository"`
	}

	err = json.Unmarshal(data, &answer)
	if err != nil {
		return "", fmt.Errorf("cargolist: the address of %s: %w", name, err)
	}

	// The starter packages share one repository, each in a folder of its name, and the hub does not give the folder.
	if answer.Repository == seeds {
		return seeds + "/tree/main/" + url.PathEscape(path.Base(name)), nil
	}

	return answer.Repository, nil
}

func (s *source) one(ctx context.Context, name string) (cargolist.Package, error) {
	pkg := cargolist.Package{Name: name, Repository: "", Releases: nil, Quarantined: false}

	data, err := get(ctx, s.files+"index/"+escaped(name), maxAnswer)
	if errors.Is(err, fs.ErrNotExist) {
		return pkg, nil
	}

	if err != nil {
		return pkg, err
	}

	for line := range bytes.Lines(data) {
		var version struct {
			Vers   string `json:"vers"`
			Sha256 string `json:"sha256"`
			Reason string `json:"yank_reason"` //nolint:tagliatelle // the hub's key
			Index  int    `json:"index"`
			Yanked bool   `json:"yanked"`
		}

		err = json.Unmarshal(line, &version)
		if err != nil {
			return pkg, fmt.Errorf("cargolist: the index of %s: %w", name, err)
		}

		entry, failed := s.entry(ctx, version.Index)
		if failed != nil {
			return pkg, failed
		}

		pkg.Releases = append(pkg.Releases, cargolist.Release{
			Version: version.Vers,
			SHA256:  version.Sha256,
			Reason:  version.Reason,
			Yanked:  version.Yanked,
			Entry:   entry,
		})
	}

	pkg.Repository, err = s.repository(ctx, name)

	return pkg, err
}

func (s *source) packages(ctx context.Context) ([]cargolist.Package, error) {
	names, err := s.names(ctx)
	if err != nil {
		return nil, err
	}

	packages := make([]cargolist.Package, len(names))
	failed := make([]error, len(names))
	slots := make(chan struct{}, atOnce)

	var group sync.WaitGroup

	for number, name := range names {
		slots <- struct{}{}

		group.Go(func() {
			defer func() { <-slots }()

			packages[number], failed[number] = s.one(ctx, name)
		})
	}

	group.Wait()

	return packages, errors.Join(failed...)
}
