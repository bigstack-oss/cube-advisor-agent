package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// fakeAppfw is app-framework as Rancher and kubectl show it: frameworks is
// what `rancher cluster ls` prints, ready whether /readyz answers.
type fakeAppfw struct {
	frameworks string
	lsErr      error
	kf         string
	ready      bool
	ran        [][]string
	kubeconfig string
}

func (f *fakeAppfw) appfw(t *testing.T) *Appfw {
	return &Appfw{Dir: t.TempDir(), Legacy: filepath.Join(t.TempDir(), "none"),
		Rancher: func(_ context.Context, args []string) ([]byte, error) {
			switch strings.Join(args[:2], " ") {
			case "cluster ls":
				return []byte(f.frameworks), f.lsErr
			case "cluster kf":
				return []byte(f.kf), nil
			}
			return nil, errors.New("unexpected rancher " + strings.Join(args, " "))
		},
		Kubectl: func(_ context.Context, kc string, args []string) ([]byte, []byte, error) {
			f.ran, f.kubeconfig = append(f.ran, args), kc
			if args[0] == "config" {
				return []byte("appfw"), nil, nil
			}
			if !f.ready {
				return nil, []byte("Unable to connect to the server: dial tcp 10.32.1.210:10443: i/o timeout\n"), errors.New("exit status 1")
			}
			return []byte("ran " + strings.Join(args, " ")), nil, nil
		}}
}

func TestAppfwStatusFollowsRancherAndTheAPI(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		f    fakeAppfw
		want string
	}{
		{"no framework", fakeAppfw{frameworks: "local\n"}, AppfwAbsent},
		{"ready", fakeAppfw{frameworks: "local\nappfw\n", kf: "apiVersion: v1\n", ready: true}, AppfwReady},
		{"api down", fakeAppfw{frameworks: "local\nappfw\n", kf: "apiVersion: v1\n"}, AppfwUnreachable},
		{"no kubeconfig", fakeAppfw{frameworks: "appfw\n", ready: true}, AppfwUnreachable},
		{"rancher down", fakeAppfw{lsErr: errors.New("exit status 1")}, AppfwUnknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := c.f.appfw(t)
			st := a.Status(ctx)
			if st.State != c.want {
				t.Fatalf("state = %+v, want %s", st, c.want)
			}
			if c.want == AppfwReady {
				if st.Framework != "appfw" || c.f.kubeconfig != a.KubeConfig() {
					t.Fatalf("status %+v via %s", st, c.f.kubeconfig)
				}
				fi, err := os.Stat(a.KubeConfig())
				if err != nil || fi.Mode().Perm() != 0o600 {
					t.Fatalf("kubeconfig %v %v", fi, err)
				}
			}
			if c.want == AppfwUnreachable && st.Error == "" {
				t.Fatalf("unreachable without a reason: %+v", st)
			}
		})
	}
}

// appctl's /opt/appfw/kubeconfig is used when Rancher gives none.
func TestAppfwFallsBackToAppctlKubeconfig(t *testing.T) {
	f := fakeAppfw{frameworks: "appfw\n", ready: true}
	a := f.appfw(t)
	if err := os.WriteFile(a.Legacy, []byte("apiVersion: v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st := a.Status(context.Background()); st.State != AppfwReady {
		t.Fatalf("%+v", st)
	}
}

func TestAppfwBrokerServesStatusAndOnlyReads(t *testing.T) {
	f := fakeAppfw{frameworks: "local\nappfw\n", kf: "apiVersion: v1\n", ready: true}
	_, audit, dir := start(t, http.NotFoundHandler(), func(s *Server) { s.Appfw = f.appfw(t) })
	c := unixClient(filepath.Join(dir, "appfw.sock"))
	resp, err := c.Get("http://broker/status")
	if err != nil {
		t.Fatal(err)
	}
	var st AppfwStatus
	_ = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if st.State != AppfwReady {
		t.Fatalf("status %+v", st)
	}
	run := func(args ...string) (int, string) {
		b, _ := json.Marshal(map[string]any{"args": args})
		resp, err := c.Post("http://broker/run", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	if code, out := run("logs", "-n", "cube-portal", "cmp-worker-5c2", "--tail", "50"); code != 200 || out != "ran logs -n cube-portal cmp-worker-5c2 --tail 50" {
		t.Fatalf("logs: %d %s", code, out)
	}
	if code, out := run("delete", "pod", "x"); code != http.StatusForbidden || !strings.Contains(out, "not an appfw-ro command") {
		t.Fatalf("delete: %d %s", code, out)
	}
	if code, out := run("get", "secrets", "-A"); code != http.StatusForbidden || !strings.Contains(out, "secrets") {
		t.Fatalf("secrets: %d %s", code, out)
	}
	if n := len(audit.calls); n != 4 || audit.calls[0].Tool != "broker:appfw" || audit.calls[2].Allowed {
		t.Fatalf("audit = %+v", audit.calls)
	}
}

func TestAppfwBrokerWithoutRancherRefuses(t *testing.T) {
	_, _, dir := start(t, http.NotFoundHandler())
	resp, err := unixClient(filepath.Join(dir, "appfw.sock")).Get("http://broker/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(out), "no Rancher CLI") {
		t.Fatalf("%d %s", resp.StatusCode, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "appfw-shell")); err == nil {
		t.Fatal("appfw-shell written on a node that cannot reach app-framework")
	}
}

// appfw-shell opens bash on the fetched kubeconfig, and says so when there
// is none.
func TestAppfwShellSetsKubeconfig(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	f := fakeAppfw{frameworks: "appfw\n", kf: "apiVersion: v1\n", ready: true}
	a := f.appfw(t)
	_, _, dir := start(t, http.NotFoundHandler(), func(s *Server) { s.Appfw = a })
	sh := AppfwShellPath(dir)
	out, err := exec.Command(sh).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "app-framework is not reachable") {
		t.Fatalf("without a kubeconfig: %q %v", out, err)
	}
	a.Status(context.Background())
	cmd := exec.Command(sh)
	cmd.Stdin = strings.NewReader("echo KC=$KUBECONFIG\n")
	out, _ = cmd.CombinedOutput()
	if !strings.Contains(string(out), "KC="+a.KubeConfig()) {
		t.Fatalf("shell: %q", out)
	}
}

func TestAppfwROClientReachesTheBroker(t *testing.T) {
	for _, c := range []string{"curl", "python3"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skip("no " + c)
		}
	}
	f := fakeAppfw{frameworks: "appfw\n", kf: "apiVersion: v1\n", ready: true}
	_, _, dir := start(t, http.NotFoundHandler(), func(s *Server) { s.Appfw = f.appfw(t) })
	out, err := exec.Command(filepath.Join(dir, "bin", "appfw-ro"), "status").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"state":"ready"`) {
		t.Fatalf("status: %q %v", out, err)
	}
	out, err = exec.Command(filepath.Join(dir, "bin", "appfw-ro"), "get", "pods", "-n", "cube-portal").CombinedOutput()
	if err != nil || string(out) != "ran get pods -n cube-portal" {
		t.Fatalf("get: %q %v", out, err)
	}
}

// A kubeconfig without a CA is marked insecure-skip-tls-verify, as sdk_app.sh
// passes the flag; one with a CA is left alone.
func TestAppfwTrustsRancherOnlyWithoutCA(t *testing.T) {
	for _, c := range []struct {
		kf   string
		want bool
	}{{"apiVersion: v1\n", true}, {"certificate-authority-data: X\n", false}} {
		f := fakeAppfw{frameworks: "appfw\n", kf: c.kf, ready: true}
		a := f.appfw(t)
		a.Status(context.Background())
		set := false
		for _, r := range f.ran {
			if strings.Join(r, " ") == "config set clusters.appfw.insecure-skip-tls-verify true" {
				set = true
			}
		}
		if set != c.want {
			t.Errorf("kubeconfig %q: insecure set = %v, ran %v", c.kf, set, f.ran)
		}
	}
}

// The paths the Advisor names match what the agent writes.
func TestAppfwPathsMatchTunnelproto(t *testing.T) {
	if got := (&Appfw{}).KubeConfig(); got != tunnelproto.AppfwKubeConfig {
		t.Errorf("kubeconfig %s, tunnelproto %s", got, tunnelproto.AppfwKubeConfig)
	}
	if got := AppfwShellPath(DefaultDir); got != tunnelproto.AppfwShell {
		t.Errorf("shell %s, tunnelproto %s", got, tunnelproto.AppfwShell)
	}
}
