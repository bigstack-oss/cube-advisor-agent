package toolplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShellReadRunsTheCommandInsideTheSandbox(t *testing.T) {
	r, rec, argv := newTestRegistry(t)
	cmd := "ps -eo pid,rss,comm --sort=-rss | head -5"
	if _, err := r.Call(context.Background(), "shell_read", map[string]string{"command": cmd}); err != nil {
		t.Fatalf("Call: %v", err)
	}
	got := *argv
	if got[0] != "systemd-run" {
		t.Fatalf("argv[0] = %q; the command must run through systemd-run", got[0])
	}
	tail := got[len(got)-4:]
	if strings.Join(tail, " ") != "-- /bin/bash -c "+cmd {
		t.Errorf("argv tail = %q; the command must be the last argument of bash -c", tail)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{
		"ProtectSystem=strict", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
		"InaccessiblePaths=-/etc/ceph/ceph.client.admin.keyring", "InaccessiblePaths=-/etc/cube/advisor-agent",
		"InaccessiblePaths=-/run/dbus", "PrivateNetwork=yes",
		"DevicePolicy=closed", "DeviceAllow=block-sd r", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("sandbox argv lacks %q", want)
		}
	}
	calls := rec.snapshot()
	if len(calls) != 1 || !calls[0].Allowed || calls[0].Args["command"] != cmd {
		t.Errorf("audit = %+v; the command must be recorded", calls)
	}
}

func TestShellReadRefusesBadArguments(t *testing.T) {
	r, _, argv := newTestRegistry(t)
	for name, args := range map[string]map[string]string{
		"no command":     {},
		"blank":          {"command": "  "},
		"extra argument": {"command": "uptime", "unit": "x"},
		"too long":       {"command": strings.Repeat("a", maxSandboxCommand+1)},
		"nul byte":       {"command": "uptime\x00rm"},
	} {
		*argv = nil
		if _, err := r.Call(context.Background(), "shell_read", args); !errors.Is(err, ErrBadArgument) {
			t.Errorf("%s: err = %v, want a bad-argument refusal", name, err)
		}
		if *argv != nil {
			t.Errorf("%s: something ran", name)
		}
	}
}

func TestSandboxBoundsItsOwnRuntime(t *testing.T) {
	if !strings.Contains(strings.Join(SandboxArgv("x", 45*time.Second), " "), "RuntimeMaxSec=45") {
		t.Error("the unit does not carry the tool's timeout")
	}
}

func TestASandboxedCommandsFailureIsItsResult(t *testing.T) {
	r, _, _ := newTestRegistry(t)
	r.run = func(ctx context.Context, argv []string, maxBytes int) ([]byte, error) {
		return []byte("lsblk: /dev/sdz: not a block device"), errors.New("exit status 32")
	}
	out, err := r.Call(context.Background(), "shell_read", map[string]string{"command": "lsblk /dev/sdz"})
	if err != nil {
		t.Fatalf("Call: %v; a command's own failure must come back as output", err)
	}
	if !strings.Contains(string(out), "not a block device") || !strings.Contains(string(out), "exit status 32") {
		t.Errorf("output = %q; want the command's output and its exit status", out)
	}
}

func TestSandboxHidesKeyringsButNotOSDDirs(t *testing.T) {
	joined := strings.Join(SandboxArgv("true", time.Minute), " ")
	if strings.Contains(joined, "InaccessiblePaths=-/var/lib/ceph ") {
		t.Error("/var/lib/ceph is hidden whole; only its keyrings should be")
	}
	if !strings.Contains(joined, `CEPH_ARGS=--client_mount_timeout=3`) {
		t.Error("the ceph CLI is not told to give up quickly")
	}
}

func TestSandboxBindsBrokersAndThrowawayScratch(t *testing.T) {
	old := SandboxBrokerDir
	SandboxBrokerDir = "/run/cube-advisor-agent/broker"
	t.Cleanup(func() { SandboxBrokerDir = old })
	argv := strings.Join(SandboxArgvFor("prom query up", time.Minute, "abc"), " ")
	for _, want := range []string{
		"TemporaryFileSystem=/run", "TemporaryFileSystem=/var/support", "BindReadOnlyPaths=-/run/log",
		"BindReadOnlyPaths=/run/cube-advisor-agent/broker",
		"Environment=PATH=/run/cube-advisor-agent/broker/bin:", "Environment=ADVISOR_CALL_ID=abc",
		"PrivateNetwork=yes",
	} {
		if !strings.Contains(argv, want) {
			t.Errorf("sandbox lacks %s", want)
		}
	}
	if strings.Contains(argv, "TemporaryFileSystem=/var/log") {
		t.Error("/var/log must stay the real, read-only logs")
	}
}

func TestSandboxGivesWritableTmpWithHostEntriesReadOnly(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"/tmp", "/var/tmp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"/tmp/hosts.txt", "/tmp/a:b", "/var/tmp/dnf.cache"} {
		if err := os.WriteFile(filepath.Join(root, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"/tmp/zookeeper", "/tmp/systemd-private-abc-httpd.service-x"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/shadow", filepath.Join(root, "/tmp/link")); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(root, "/tmp/sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	old := sandboxHostRoot
	sandboxHostRoot = root
	defer func() { sandboxHostRoot = old }()
	argv := SandboxArgvFor("ls /tmp", time.Minute, "")
	joined := strings.Join(argv, "\n") + "\n"

	for _, want := range []string{
		"TemporaryFileSystem=/tmp:mode=1777,size=" + sandboxTmpSize,
		"TemporaryFileSystem=/var/tmp:mode=1777,size=" + sandboxTmpSize,
		"BindReadOnlyPaths=-/tmp/hosts.txt", "BindReadOnlyPaths=-/tmp/zookeeper",
		"BindReadOnlyPaths=-/var/tmp/dnf.cache",
		"Environment=HOME=/tmp", "Environment=TMPDIR=/tmp",
	} {
		if !strings.Contains(joined, want+"\n") {
			t.Errorf("sandbox lacks %s", want)
		}
	}
	for _, bad := range []string{"/tmp/a:b", "systemd-private", "/tmp/link", "/tmp/sock", root} {
		if strings.Contains(joined, bad) {
			t.Errorf("argv carries %s; only plain host files and directories may show through", bad)
		}
	}
	for _, a := range argv {
		if strings.HasPrefix(a, "PrivateTmp") {
			t.Errorf("argv has %q; host /tmp entries must stay visible", a)
		}
	}
}

func TestSandboxBindsAtMostMaxTmpEntries(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < maxTmpBinds+10; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(tmpEntries(root)); n != maxTmpBinds {
		t.Errorf("bound %d entries, want %d", n, maxTmpBinds)
	}
}

func TestSandboxCausedErrorsCarryANote(t *testing.T) {
	r, _, _ := newTestRegistry(t)
	for out, want := range map[string]bool{
		"mktemp: failed to create file via template '/tmp/x.XXXXXX': Read-only file system":                            true,
		"/usr/sbin/hex_tuning: line 35: $TUNING_TMPFILE: ambiguous redirect\n/bin/bash: /tmp/a: Read-only file system": true,
		"touch: cannot touch '/etc/x': Read-only file system":                                                          true,
		"curl: (7) Failed to connect to 10.0.0.1 port 80: Network is unreachable":                                      true,
		"ping: connect: Network is unreachable":                                                                        true,
		"total 4\n-rw-r--r-- 1 root root 0 hosts.txt":                                                                  false,
		// Log contents are evidence about the node, never a sandbox artifact.
		`ts=2026-12-03T01:02:03Z lvl=error msg="failed to send email" err="dial tcp 10.32.1.210:2525: connect: connection refused"`: false,
		"Dec 03 01:02:03 c1 kernel: EXT4-fs error (device sda2): Read-only file system":                                             false,
		"2026-12-03 01:02:03 ERROR mysqld: write failed: Read-only file system":                                                     false,
		"Dec 03 01:02:03 c1 chronyd[812]: Could not resolve host ntp.example: Network is unreachable":                               false,
		"ping: c1: Name or service not known":                                                                                       false,
		"curl: (7) Failed to connect to 127.0.0.1 port 9090: Connection refused":                                                    false,
	} {
		r.run = func(ctx context.Context, argv []string, maxBytes int) ([]byte, error) {
			return []byte(out), errors.New("exit status 1")
		}
		got, err := r.Call(context.Background(), "shell_read", map[string]string{"command": "x"})
		if err != nil {
			t.Fatalf("Call: %v", err)
		}
		if has := strings.Contains(string(got), "[sandbox note:"); has != want {
			t.Errorf("%q: note present = %v, want %v", out, has, want)
		}
		if !strings.HasPrefix(string(got), out) {
			t.Errorf("%q: the command's own output must come first", out)
		}
	}
}

func TestSandboxBindsRunMarkersButNoKeysLogsOrSockets(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"cube_commit_done", "health_kafka_check", "sshd.pid", "bootstrap_done",
		"hex_config_commit_times", "ec2.key", "cube_bootstrap.log", "cube_a:b", "motd"} {
		if err := os.WriteFile(filepath.Join(root, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "cube_dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/shadow", filepath.Join(root, "cube_link")); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(root, "cube_sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	old := sandboxRunRoot
	sandboxRunRoot = root
	defer func() { sandboxRunRoot = old }()
	argv := strings.Join(SandboxArgvFor("ls /run", time.Minute, ""), "\n")

	for _, f := range []string{"bootstrap_done", "cube_commit_done", "health_kafka_check", "hex_config_commit_times", "sshd.pid"} {
		if !strings.Contains(argv, "BindReadOnlyPaths=-"+filepath.Join(root, f)+"\n") {
			t.Errorf("argv does not bind %s read-only", f)
		}
	}
	for _, f := range []string{"ec2.key", "cube_bootstrap.log", "cube_a:b", "motd", "cube_dir", "cube_link", "cube_sock"} {
		if strings.Contains(argv, filepath.Join(root, f)) {
			t.Errorf("argv binds %s; only allowlisted regular files may show through", f)
		}
	}
}
