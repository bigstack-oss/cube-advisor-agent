package toolplane

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
)

// Audit log rotation limits: at most (AuditKeep+1) * AuditMaxBytes on disk.
const (
	AuditMaxBytes = 50 << 20
	AuditKeep     = 5
)

// rotatingFile is an append-only file rotated to path.1 … path.<keep> at max bytes.
type rotatingFile struct {
	mu     sync.Mutex
	path   string
	max    int64
	keep   int
	f      *os.File
	size   int64
	closed bool
}

// openRotating opens path for append; an existing file over max is trimmed to
// its newest max bytes as path.1 so space is freed at once.
func openRotating(path string, max int64, keep int) (*rotatingFile, error) {
	r := &rotatingFile{path: path, max: max, keep: keep}
	if fi, err := os.Stat(path); err == nil && fi.Size() >= max {
		if fi.Size() > max {
			if err := r.trimOversized(fi.Size()); err != nil {
				fmt.Fprintf(os.Stderr, "toolplane: audit trim failed, rotating whole file: %v\n", err)
			}
		}
		if _, err := os.Stat(path); err == nil {
			r.shift()
		}
	}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *rotatingFile) open() error {
	// 0644: the customer must be able to read this without root. It contains
	// what was asked and what ran, never tool output.
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("toolplane: open audit log: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("toolplane: stat audit log: %w", err)
	}
	r.f, r.size = f, fi.Size()
	return nil
}

func (r *rotatingFile) name(n int) string { return r.path + "." + strconv.Itoa(n) }

// shift drops path.<keep> and renames path.N to path.N+1, then path to path.1.
func (r *rotatingFile) shift() {
	os.Remove(r.name(r.keep))
	for n := r.keep - 1; n >= 1; n-- {
		os.Rename(r.name(n), r.name(n+1))
	}
	if r.keep < 1 {
		os.Remove(r.path)
		return
	}
	os.Rename(r.path, r.name(1))
}

// trimOversized copies the newest whole lines (≤ max bytes) of path into
// path.1 and removes path.
func (r *rotatingFile) trimOversized(size int64) error {
	src, err := os.Open(r.path)
	if err != nil {
		return err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return err
	}
	if _, err := src.Seek(size-r.max, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReader(src)
	// Drop the partial line at the cut.
	if _, err := br.ReadBytes('\n'); err != nil && err != io.EOF {
		return err
	}
	tmp := r.path + ".trim"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fi.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, br); err != nil {
		dst.Close()
		os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	keepOwner(tmp, fi)
	return os.Rename(tmp, r.path)
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, os.ErrClosed
	}
	// Reopen after a failed rotate.
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	if r.size > 0 && r.size+int64(len(p)) > r.max {
		if err := r.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *rotatingFile) rotate() error {
	r.f.Close()
	r.f = nil
	r.shift()
	return r.open()
}

func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
