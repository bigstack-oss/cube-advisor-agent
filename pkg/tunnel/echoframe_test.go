package tunnel

import (
	"bytes"
	"io"
	"testing"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

func TestFramesCarryDataAndEchoStatesInOrder(t *testing.T) {
	var buf bytes.Buffer
	fw := NewFrameWriter(&buf)
	big := bytes.Repeat([]byte("x"), maxFrame+10)
	_, _ = fw.Write([]byte("pass"))
	_ = fw.WriteEcho(tunnelproto.EchoState{Mode: tunnelproto.EchoHidden, In: 7})
	_ = fw.frame(9, []byte("from a newer agent"))
	_, _ = fw.Write(big)

	var order []string
	fr := NewFrameReader(&buf, func(s tunnelproto.EchoState) {
		order = append(order, string(s.Mode))
		if s.In != 7 {
			t.Errorf("in = %d, want 7", s.In)
		}
	})
	got, err := io.ReadAll(readerFunc(func(p []byte) (int, error) {
		n, err := fr.Read(p)
		if n > 0 {
			order = append(order, "data")
		}
		return n, err
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append([]byte("pass"), big...)) {
		t.Errorf("data is %d bytes, want %d", len(got), 4+len(big))
	}
	if len(order) < 3 || order[0] != "data" || order[1] != "hidden" || order[2] != "data" {
		t.Errorf("order = %v, want data, hidden, data…", order)
	}
}

func TestATruncatedFrameIsAnError(t *testing.T) {
	var buf bytes.Buffer
	_, _ = NewFrameWriter(&buf).Write([]byte("hello"))
	fr := NewFrameReader(bytes.NewReader(buf.Bytes()[:7]), nil)
	if _, err := io.ReadAll(fr); err != io.ErrUnexpectedEOF {
		t.Errorf("err = %v, want unexpected EOF", err)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
