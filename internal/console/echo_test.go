package console

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnel"
	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

type fixedSampler struct{ mode tunnelproto.EchoMode }

func (f fixedSampler) Mode() tunnelproto.EchoMode { return f.mode }

func TestServeEchoReportsTheModeAfterEachInputWrite(t *testing.T) {
	dial, _ := fakeSSHD(t)
	h := &Handler{NodeID: "ctl1", Dial: dial,
		Sampler: func(net.Conn) EchoSampler { return fixedSampler{tunnelproto.EchoHidden} }}

	toAgent, fromTest := io.Pipe()
	toTest, fromAgent := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- h.ServeEcho(context.Background(), "ctl1", rw{in: toAgent, out: fromAgent}) }()

	var mu sync.Mutex
	var got []tunnelproto.EchoState
	fr := tunnel.NewFrameReader(toTest, func(s tunnelproto.EchoState) {
		mu.Lock()
		got = append(got, s)
		mu.Unlock()
	})
	data := make(chan []byte, 8)
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := fr.Read(buf)
			if n > 0 {
				data <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				return
			}
		}
	}()
	var out []byte
	for _, in := range []string{"ssh", "ab"} {
		if _, err := fromTest.Write([]byte(in)); err != nil {
			t.Fatal(err)
		}
		select {
		case b := <-data:
			out = append(out, b...)
		case <-time.After(time.Second):
			t.Fatalf("no output for %q", in)
		}
	}
	if string(out) != "SSHAB" {
		t.Errorf("data = %q, want SSHAB", out)
	}
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 })
	_ = fromTest.Close()
	<-done

	mu.Lock()
	defer mu.Unlock()
	want := []tunnelproto.EchoState{{Mode: tunnelproto.EchoHidden, In: 3}, {Mode: tunnelproto.EchoHidden, In: 5}}
	if got[0] != want[0] || got[1] != want[1] {
		t.Errorf("echo states = %+v, want %+v", got, want)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out")
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		echo, icanon bool
		fg           string
		want         tunnelproto.EchoMode
	}{
		{true, true, "bash", tunnelproto.EchoShown},     // cooked shell, cat
		{false, true, "sudo", tunnelproto.EchoHidden},   // password prompt
		{false, true, "passwd", tunnelproto.EchoHidden}, // password prompt
		{false, false, "bash", tunnelproto.EchoShown},   // readline echoes itself
		{false, false, "vim", tunnelproto.EchoShown},    // vim keys are recorded
		{false, false, "ssh", tunnelproto.EchoUnknown},  // nested: the real PTY is remote
		{false, false, "tmux", tunnelproto.EchoUnknown},
	} {
		if got := classify(c.echo, c.icanon, func() string { return c.fg }); got != c.want {
			t.Errorf("classify(echo=%v, icanon=%v, %s) = %s, want %s", c.echo, c.icanon, c.fg, got, c.want)
		}
	}
}
