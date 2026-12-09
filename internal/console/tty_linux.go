package console

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// findRetry spaces PTY lookups while the session has none yet.
const findRetry = 200 * time.Millisecond

// ptySampler reads the termios of the PTY whose shell sshd started for the
// connection from local port port.
type ptySampler struct {
	proc, dev string
	port      int // our end's local port
	sshPort   int

	shell int    // session leader on the PTY; 0 until found
	tty   uint64 // its tty_nr
	pts   string // /dev/pts/N
	tried time.Time
}

func newPTYSampler(port int) EchoSampler {
	return &ptySampler{proc: "/proc", dev: "/dev", port: port, sshPort: 22}
}

func (s *ptySampler) Mode() tunnelproto.EchoMode {
	st, ok := s.shellStat()
	if !ok {
		if time.Since(s.tried) < findRetry {
			return tunnelproto.EchoUnknown
		}
		s.tried = time.Now()
		if !s.find() {
			return tunnelproto.EchoUnknown
		}
		if st, ok = s.shellStat(); !ok {
			return tunnelproto.EchoUnknown
		}
	}
	lflag, err := lflags(s.pts)
	if err != nil {
		s.shell = 0
		return tunnelproto.EchoUnknown
	}
	return classify(lflag&syscall.ECHO != 0, lflag&syscall.ICANON != 0, func() string {
		return s.comm(st.tpgid)
	})
}

// shellStat re-reads the shell's stat; false once it is gone or moved tty.
func (s *ptySampler) shellStat() (procStat, bool) {
	if s.shell == 0 {
		return procStat{}, false
	}
	st, err := readStat(s.proc, s.shell)
	if err != nil || st.tty != s.tty {
		s.shell = 0
		return procStat{}, false
	}
	return st, true
}

// find locates the PTY: the server side of our TCP connection, the sshd
// processes holding it, and the session leader with a pts below them.
func (s *ptySampler) find() bool {
	inode := s.socketInode()
	if inode == "" {
		return false
	}
	procs := readAllStats(s.proc)
	want := "socket:[" + inode + "]"
	children := map[int][]int{}
	var queue []int
	for pid, st := range procs {
		children[st.ppid] = append(children[st.ppid], pid)
		if strings.HasPrefix(st.comm, "sshd") && s.holds(pid, want) {
			queue = append(queue, pid)
		}
	}
	seen := map[int]bool{}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		st := procs[pid]
		if st.sid == pid && st.tty != 0 {
			if pts, ok := s.ptsPath(st.tty); ok {
				s.shell, s.tty, s.pts = pid, st.tty, pts
				return true
			}
		}
		queue = append(queue, children[pid]...)
	}
	return false
}

// socketInode is the inode of sshd's end of our loopback connection.
func (s *ptySampler) socketInode() string {
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		f, err := os.Open(filepath.Join(s.proc, name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 || hexPort(fl[1]) != s.sshPort {
				continue
			}
			if hexPort(fl[2]) == s.port {
				_ = f.Close()
				return fl[9]
			}
		}
		_ = f.Close()
	}
	return ""
}

// hexPort is the port of a /proc/net/tcp "ADDR:PORT" field.
func hexPort(f string) int {
	p, err := strconv.ParseUint(f[strings.LastIndexByte(f, ':')+1:], 16, 16)
	if err != nil {
		return -1
	}
	return int(p)
}

func (s *ptySampler) holds(pid int, target string) bool {
	dir := filepath.Join(s.proc, strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if l, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil && l == target {
			return true
		}
	}
	return false
}

// ptsPath maps a tty_nr to /dev/pts/N, checked against the device node.
func (s *ptySampler) ptsPath(tty uint64) (string, bool) {
	major := (tty >> 8) & 0xfff
	minor := (tty & 0xff) | ((tty >> 12) & 0xfff00)
	if major < 136 || major > 143 {
		return "", false
	}
	path := filepath.Join(s.dev, "pts", strconv.FormatUint((major-136)*256+minor, 10))
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return "", false
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFCHR || devMajor(st.Rdev) != major || devMinor(st.Rdev) != minor {
		return "", false
	}
	return path, true
}

func (s *ptySampler) comm(pid int) string {
	if pid <= 0 {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(s.proc, strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func devMajor(d uint64) uint64 { return ((d >> 8) & 0xfff) | ((d >> 32) &^ 0xfff) }
func devMinor(d uint64) uint64 { return (d & 0xff) | ((d >> 12) &^ 0xff) }

// lflags reads the PTY's local mode flags. The slave is opened and closed
// each time: holding it open would keep sshd from seeing the shell's end.
func lflags(path string) (uint32, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)
	var t syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCGETS, uintptr(unsafe.Pointer(&t))); e != 0 {
		return 0, e
	}
	return t.Lflag, nil
}

type procStat struct {
	comm             string
	ppid, sid, tpgid int
	tty              uint64
}

func readStat(proc string, pid int) (procStat, error) {
	b, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "stat"))
	if err != nil {
		return procStat{}, err
	}
	return parseStat(string(b))
}

// parseStat reads comm, ppid, session, tty_nr and tpgid from /proc/PID/stat.
func parseStat(s string) (procStat, error) {
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return procStat{}, fmt.Errorf("stat: no comm")
	}
	f := strings.Fields(s[end+1:])
	// state ppid pgrp session tty_nr tpgid
	if len(f) < 6 {
		return procStat{}, fmt.Errorf("stat: short")
	}
	ppid, e1 := strconv.Atoi(f[1])
	sid, e2 := strconv.Atoi(f[3])
	tty, e3 := strconv.ParseInt(f[4], 10, 64)
	tpgid, e4 := strconv.Atoi(f[5])
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return procStat{}, fmt.Errorf("stat: bad field")
	}
	return procStat{comm: s[open+1 : end], ppid: ppid, sid: sid, tty: uint64(uint32(tty)), tpgid: tpgid}, nil
}

func readAllStats(proc string) map[int]procStat {
	out := map[int]procStat{}
	ents, err := os.ReadDir(proc)
	if err != nil {
		return out
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if st, err := readStat(proc, pid); err == nil {
			out[pid] = st
		}
	}
	return out
}
