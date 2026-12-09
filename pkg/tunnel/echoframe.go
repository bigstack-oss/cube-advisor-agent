package tunnel

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// Frame kinds on the agent→SaaS side of a console channel opened with
// EchoState. A frame is: kind (1 byte), length (4 bytes, big endian), payload.
const (
	frameData byte = 0
	frameEcho byte = 1
)

// maxFrame bounds one frame's payload.
const maxFrame = 64 * 1024

// WithEchoState asks the agent for echo-state frames on a console ssh channel.
func WithEchoState() OpenOption {
	return func(o *tunnelproto.ChannelOpen) { o.EchoState = true }
}

// FrameWriter writes data and echo-state frames to w. Safe for concurrent use.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewFrameWriter(w io.Writer) *FrameWriter { return &FrameWriter{w: w} }

// Write sends p as data frames.
func (f *FrameWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		c := min(len(p), maxFrame)
		if err := f.frame(frameData, p[:c]); err != nil {
			return n, err
		}
		n += c
		p = p[c:]
	}
	return n, nil
}

// WriteEcho sends one echo-state frame.
func (f *FrameWriter) WriteEcho(s tunnelproto.EchoState) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return f.frame(frameEcho, b)
}

func (f *FrameWriter) frame(kind byte, p []byte) error {
	buf := make([]byte, 5+len(p))
	buf[0] = kind
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(p)))
	copy(buf[5:], p)
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.w.Write(buf)
	return err
}

// FrameReader reads a framed stream: data comes out of Read, echo states go
// to OnEcho in stream order. Unknown frame kinds are skipped.
type FrameReader struct {
	r      *bufio.Reader
	onEcho func(tunnelproto.EchoState)
	left   int // data bytes left in the current frame
}

func NewFrameReader(r io.Reader, onEcho func(tunnelproto.EchoState)) *FrameReader {
	return &FrameReader{r: bufio.NewReader(r), onEcho: onEcho}
}

func (f *FrameReader) Read(p []byte) (int, error) {
	for f.left == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(f.r, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint32(hdr[1:]))
		if n > maxFrame {
			return 0, fmt.Errorf("tunnel: frame of %d bytes, max is %d", n, maxFrame)
		}
		switch hdr[0] {
		case frameData:
			f.left = n
		case frameEcho:
			b := make([]byte, n)
			if _, err := io.ReadFull(f.r, b); err != nil {
				return 0, err
			}
			var s tunnelproto.EchoState
			if err := json.Unmarshal(b, &s); err != nil {
				return 0, fmt.Errorf("tunnel: echo frame: %w", err)
			}
			if f.onEcho != nil {
				f.onEcho(s)
			}
		default:
			if _, err := f.r.Discard(n); err != nil {
				return 0, err
			}
		}
	}
	if len(p) > f.left {
		p = p[:f.left]
	}
	n, err := f.r.Read(p)
	f.left -= n
	if err == io.EOF && f.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
