package console

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnel"
	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// EchoSampler reports the echo mode of the PTY behind one sshd connection.
type EchoSampler interface {
	Mode() tunnelproto.EchoMode
}

// ServeEcho is Serve with the output framed: after each write of input to
// sshd, it samples the session's PTY and sends an EchoState, so the SaaS
// knows exactly which typed keys were hidden (CONSOLE-R6c).
func (h *Handler) ServeEcho(ctx context.Context, target string, rw io.ReadWriter) error {
	return h.serve(ctx, target, rw, true)
}

// newSampler builds the sampler for a connection to local sshd.
func (h *Handler) newSampler(local net.Conn) EchoSampler {
	if h.Sampler != nil {
		return h.Sampler(local)
	}
	addr, ok := local.LocalAddr().(*net.TCPAddr)
	if !ok {
		return unknownSampler{}
	}
	return newPTYSampler(addr.Port)
}

type unknownSampler struct{}

func (unknownSampler) Mode() tunnelproto.EchoMode { return tunnelproto.EchoUnknown }

// pipeEcho is pipe with framed output and an EchoState after each input write.
func pipeEcho(ctx context.Context, remote io.ReadWriter, local net.Conn, s EchoSampler) error {
	fw := tunnel.NewFrameWriter(remote)
	done := make(chan error, 2)
	var once sync.Once
	stop := func() { once.Do(func() { _ = local.Close() }) }

	go func() {
		done <- copyInput(local, remote, fw, s)
		stop()
	}()
	go func() {
		_, err := io.Copy(fw, local)
		done <- err
		stop()
	}()

	select {
	case err := <-done:
		stop()
		if err != nil && !isClosed(err) {
			return err
		}
		return nil
	case <-ctx.Done():
		stop()
		return ctx.Err()
	}
}

// copyInput copies remote to local and reports the mode after each write.
func copyInput(local io.Writer, remote io.Reader, fw *tunnel.FrameWriter, s EchoSampler) error {
	buf := make([]byte, 32*1024)
	var in uint64
	for {
		n, err := remote.Read(buf)
		if n > 0 {
			if _, werr := local.Write(buf[:n]); werr != nil {
				return werr
			}
			in += uint64(n)
			if werr := fw.WriteEcho(tunnelproto.EchoState{Mode: s.Mode(), In: in}); werr != nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
	}
}

// nested names programs that put this PTY in raw mode while another terminal
// takes the typing: a hidden prompt there cannot be seen from here.
var nested = map[string]bool{
	"ssh": true, "sshpass": true, "sudo": true, "su": true, "tmux": true, "screen": true,
	"telnet": true, "mosh-client": true, "virsh": true, "docker": true, "podman": true,
	"kubectl": true, "crictl": true, "nerdctl": true, "ipmitool": true, "minicom": true,
	"picocom": true, "script": true, "expect": true, "socat": true, "nc": true, "ncat": true,
}

// classify maps termios flags to a mode. ECHO off with ICANON on is a
// no-echo prompt (getpass, sudo, read -s). ECHO and ICANON both off is a
// program echoing for itself (readline, vim, less), unless fg — the
// foreground program — is a nested terminal.
func classify(echo, icanon bool, fg func() string) tunnelproto.EchoMode {
	switch {
	case echo:
		return tunnelproto.EchoShown
	case icanon:
		return tunnelproto.EchoHidden
	case nested[fg()]:
		return tunnelproto.EchoUnknown
	}
	return tunnelproto.EchoShown
}
