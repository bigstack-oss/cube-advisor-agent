package console

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"unsafe"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// openPTY opens a pty pair and returns the master fd and the slave's number.
func openPTY(t *testing.T) (int, int) {
	t.Helper()
	m, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Close(m) })
	var unlock int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(m), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		t.Fatalf("unlockpt: %v", e)
	}
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(m), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		t.Fatalf("ptsname: %v", e)
	}
	return m, int(n)
}

func setLflag(t *testing.T, fd int, echo, icanon bool) {
	t.Helper()
	var tio syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCGETS, uintptr(unsafe.Pointer(&tio))); e != 0 {
		t.Fatal(e)
	}
	tio.Lflag &^= syscall.ECHO | syscall.ICANON
	if echo {
		tio.Lflag |= syscall.ECHO
	}
	if icanon {
		tio.Lflag |= syscall.ICANON
	}
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCSETS, uintptr(unsafe.Pointer(&tio))); e != 0 {
		t.Fatal(e)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeProc lays out sshd (pid 100) holding the server socket of a loopback
// connection from port 40000, and a shell (pid 102) on pts n under it.
func fakeProc(t *testing.T, n int, fg string) string {
	t.Helper()
	proc := t.TempDir()
	write(t, filepath.Join(proc, "net/tcp"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 0100007F:9C40 0100007F:0016 01 00000000:00000000 00:00000000 00000000     0        0 11111 1\n"+
			"   1: 0100007F:0016 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 22222 1\n")
	major, minor := 136+n/256, n%256
	tty := (major << 8) | minor
	write(t, filepath.Join(proc, "100/stat"), "100 (sshd) S 1 100 100 0 -1 0")
	write(t, filepath.Join(proc, "101/stat"), "101 (sshd) S 100 100 100 0 -1 0")
	write(t, filepath.Join(proc, "102/stat"), fmt.Sprintf("102 (bash) S 101 102 102 %d 103 0", tty))
	write(t, filepath.Join(proc, "103/stat"), fmt.Sprintf("103 (%s) S 102 103 102 %d 103 0", fg, tty))
	write(t, filepath.Join(proc, "103/comm"), fg+"\n")
	write(t, filepath.Join(proc, "999/stat"), fmt.Sprintf("999 (bash) S 1 999 999 %d 999 0", tty))
	if err := os.MkdirAll(filepath.Join(proc, "100/fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[22222]", filepath.Join(proc, "100/fd/3")); err != nil {
		t.Fatal(err)
	}
	return proc
}

func TestPTYSamplerReadsTheSessionsTermios(t *testing.T) {
	m, n := openPTY(t)
	s := &ptySampler{proc: fakeProc(t, n, "sudo"), dev: "/dev", port: 40000, sshPort: 22}

	setLflag(t, m, false, true)
	if got := s.Mode(); got != tunnelproto.EchoHidden {
		t.Fatalf("echo off, icanon on: %s, want hidden", got)
	}
	if s.shell != 102 || s.pts != "/dev/pts/"+strconv.Itoa(n) {
		t.Errorf("found shell %d on %s, want 102 on /dev/pts/%d", s.shell, s.pts, n)
	}
	setLflag(t, m, true, true)
	if got := s.Mode(); got != tunnelproto.EchoShown {
		t.Errorf("echo on: %s, want shown", got)
	}
	setLflag(t, m, false, false)
	if got := s.Mode(); got != tunnelproto.EchoUnknown {
		t.Errorf("raw under sudo: %s, want unknown", got)
	}
}

func TestPTYSamplerIsUnknownWithoutTheConnection(t *testing.T) {
	_, n := openPTY(t)
	s := &ptySampler{proc: fakeProc(t, n, "bash"), dev: "/dev", port: 40001, sshPort: 22}
	if got := s.Mode(); got != tunnelproto.EchoUnknown {
		t.Errorf("mode = %s, want unknown", got)
	}
}

func TestParseStatTakesTheLastParen(t *testing.T) {
	st, err := parseStat("7 (a) b (c)) S 1 7 7 34816 7 0")
	if err != nil {
		t.Fatal(err)
	}
	if st.comm != "a) b (c)" || st.ppid != 1 || st.sid != 7 || st.tty != 34816 || st.tpgid != 7 {
		t.Errorf("parsed %+v", st)
	}
}
