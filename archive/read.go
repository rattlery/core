//nolint:wrapcheck // the contract returns an error of the reader, writer or disk as it came
package archive

import (
	"crypto/sha256"
	"io"

	"github.com/rattlery/core/manifest"
)

const chunk = 32768

//nolint:errorlint // a wrapped end of stream is an error of the reader, as the contract says
func isEOF(err error) bool { return err == io.EOF }

//nolint:errorlint,err113 // as above
func isEnd(err error) bool { return err == io.EOF || err == io.ErrUnexpectedEOF }

type sink interface {
	begin(ent entry) error
	write(p []byte) error
	end() error
}

type discard struct{}

func (discard) begin(entry) error  { return nil }
func (discard) write([]byte) error { return nil }
func (discard) end() error         { return nil }

type scanner struct {
	in    io.Reader
	sk    sink
	tr    *tracker
	size  int64
	off   int64
	stats Stats
	buf   [block]byte
	data  [chunk]byte
}

func Validate(r io.Reader, size int64) (string, Stats, error) {
	sum, stats, err := scan(r, size, discard{})
	if err != nil {
		return "", Stats{}, err
	}

	return manifest.FormatHash(sum), stats, nil
}

func scan(src io.Reader, size int64, snk sink) ([sha256.Size]byte, Stats, error) {
	var sum [sha256.Size]byte

	if !sizeOK(size) {
		return sum, Stats{}, CodeBadSize
	}

	digest := sha256.New()
	scn := &scanner{
		in:    io.TeeReader(io.LimitReader(src, size+1), digest),
		size:  size,
		off:   0,
		stats: Stats{Entries: 0, Bytes: 0},
		tr:    newTracker(),
		sk:    snk,
		buf:   [block]byte{},
		data:  [chunk]byte{},
	}

	err := scn.run()
	if err != nil {
		return sum, Stats{}, err
	}

	digest.Sum(sum[:0])

	return sum, scn.stats, nil
}

func (s *scanner) read(dst []byte) error {
	_, err := io.ReadFull(s.in, dst)
	if isEnd(err) {
		return CodeBadSize
	}

	if err != nil {
		return err
	}

	s.off += int64(len(dst))

	return nil
}

func (s *scanner) run() error {
	for {
		if s.off == s.size {
			return CodeTrailing
		}

		err := s.read(s.buf[:])
		if err != nil {
			return err
		}

		if s.buf == [block]byte{} {
			return s.finish()
		}

		err = s.next()
		if err != nil {
			return err
		}
	}
}

func (s *scanner) finish() error {
	if s.off == s.size {
		return CodeTrailing
	}

	err := s.read(s.buf[:])
	if err != nil {
		return err
	}

	if s.buf != [block]byte{} {
		return CodeTrailing
	}

	var extra [1]byte

	_, err = io.ReadFull(s.in, extra[:])

	switch {
	case err == nil && s.off == s.size:
		return CodeBadSize
	case err == nil:
		return CodeTrailing
	case isEOF(err) && s.off == s.size:
		return nil
	case isEOF(err):
		return CodeBadSize
	}

	return err
}

func (s *scanner) next() error {
	if s.stats.Entries == maxEntries {
		return CodeTooMany
	}

	ent, err := parseHeader(&s.buf)
	if err != nil {
		return err
	}

	err = s.tr.add(ent.path, ent.leaf)
	if err != nil {
		return err
	}

	if s.off+padded(ent.size) > s.size {
		return CodeBadSize
	}

	err = s.sk.begin(ent)
	if err != nil {
		return err
	}

	err = s.body(ent.size)
	if err != nil {
		return err
	}

	err = s.sk.end()
	if err != nil {
		return err
	}

	s.stats.Entries++
	s.stats.Bytes += ent.size

	return nil
}

func (s *scanner) body(size int64) error {
	for left := size; left > 0; {
		part := s.data[:min(left, chunk)]

		err := s.read(part)
		if err != nil {
			return err
		}

		err = s.sk.write(part)
		if err != nil {
			return err
		}

		left -= int64(len(part))
	}

	pad := s.buf[:padded(size)-size]

	err := s.read(pad)
	if err != nil {
		return err
	}

	for _, c := range pad {
		if c != 0 {
			return CodeBadHeader
		}
	}

	return nil
}
