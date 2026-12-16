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
// what `rancher cluster ls` prints, ready whether its API answers, refused
// the stderr of an API that turns the caller away. Like Rancher's cluster
// proxy, it answers 404 for /readyz and /livez.
type fakeAppfw struct {
	frameworks string
	lsErr      error
	kf         string
	ready      bool
	refused    string
	ran        [][]string
	kubeconfig string
	kfFor      string
}

func (f *fakeAppfw) appfw(t *testing.T) *Appfw {
	return &Appfw{Dir: t.TempDir(), Legacy: filepath.Join(t.TempDir(), "none"),
		Rancher: func(_ context.Context, args []string) ([]byte, error) {
			switch strings.Join(args[:2], " ") {
			case "cluster ls":
				return []byte(f.frameworks), f.lsErr
			case "cluster kf":
				f.kfFor = args[2]
				return []byte(f.kf), nil
			}
			return nil, errors.New("unexpected rancher " + strings.Join(args, " "))
		},
		Kubectl: func(_ context.Context, kc string, args []string) ([]byte, []byte, error) {
			f.ran, f.kubeconfig = append(f.ran, args), kc
			if args[0] == "config" {
				return []byte("appfw"), nil, nil
			}
			if len(args) == 4 && args[1] == "get" && args[2] == "--raw" && (args[3] == "/readyz" || args[3] == "/livez") {
				return nil, []byte("Error from server (NotFound): the server could not find the requested resource\n"), errors.New("exit status 1")
			}
			if f.refused != "" {
				return nil, []byte(f.refused), errors.New("exit status 1")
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
		{"forbidden", fakeAppfw{frameworks: "appfw\n", kf: "apiVersion: v1\n",
			refused: "Error from server (Forbidden): forbidden: User \"u-x\" cannot get path \"/version\"\n"}, AppfwRefused},
		{"unauthorized", fakeAppfw{frameworks: "appfw\n", kf: "apiVersion: v1\n",
			refused: "error: You must be logged in to the server (Unauthorized)\n"}, AppfwRefused},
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
			if (c.want == AppfwUnreachable || c.want == AppfwRefused) && st.Error == "" {
				t.Fatalf("%s without a reason: %+v", c.want, st)
			}
			if c.f.refused != "" {
				code := map[string]string{"forbidden": "403", "unauthorized": "401"}[c.name]
				if !strings.HasPrefix(st.Error, code) {
					t.Fatalf("reason %q does not say %s", st.Error, code)
				}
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

// cube-r730, run 11: CubeCMP had added four RKE2 clusters to the same
// Rancher, so "the first cluster that is not local" was a CMP tenant cluster.
const r730Clusters = "c-m-75kb2xzb test1210\nc-m-bqjcbbgz demotest2\nc-m-tj4q74h8 cmp-test2\n" +
	"c-m-w5fcrrzh demo1210\nc-m-wxtjjqtl appfw\nlocal local\n"

func TestAppfwFindsTheFrameworkAmongCMPClusters(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, ls, legacy, want string
	}{
		{"installer name", r730Clusters, "", "appfw"},
		{"cubecos installer name", "c-1 cmp-a\nc-2 app-framework\nc-3 cmp-b\nlocal local\n", "", "app-framework"},
		{"appctl kubeconfig wins", "c-1 cmp-a\nc-2 fw-lab\nc-3 appfw\nlocal local\n",
			"clusters:\n- cluster:\n    server: \"https://10.32.1.210:10443/k8s/clusters/c-2\"\n", "fw-lab"},
		{"one other cluster", "c-9 my-framework\nlocal local\n", "", "my-framework"},
		{"names only", "local\nappfw\n", "", "appfw"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := fakeAppfw{frameworks: c.ls, kf: "apiVersion: v1\n", ready: true}
			a := f.appfw(t)
			if c.legacy != "" {
				if err := os.WriteFile(a.Legacy, []byte(c.legacy), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			st := a.Status(ctx)
			if st.State != AppfwReady || st.Framework != c.want || f.kfFor != c.want {
				t.Fatalf("status %+v, kubeconfig of %q; want ready %s", st, f.kfFor, c.want)
			}
		})
	}
}

// Three CMP clusters and none that is app-framework: the agent says it can't
// tell, naming them, rather than shelling into a tenant's cluster.
func TestAppfwRefusesToGuessAmongClusters(t *testing.T) {
	f := fakeAppfw{frameworks: "c-1 test1210\nc-2 demotest2\nc-3 cmp-test2\nlocal local\n", kf: "apiVersion: v1\n", ready: true}
	a := f.appfw(t)
	st := a.Status(context.Background())
	if st.State != AppfwUnknown || !strings.Contains(st.Error, "test1210, demotest2, cmp-test2") || f.kfFor != "" {
		t.Fatalf("status %+v, kubeconfig of %q", st, f.kfFor)
	}
}

// cube-r730, run 11: systemd starts the agent with no HOME, and the Rancher
// CLI then exits "$HOME is not defined", so app-framework was never seen.
func TestAppfwRunsRancherWithoutHome(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "rancher")
	script := "#!/bin/sh\n[ -n \"$HOME\" ] || { echo 'level=fatal msg=\"$HOME is not defined\"' >&2; exit 1; }\n" +
		"case \"$1 $2\" in\n\"cluster ls\") printf '" + strings.ReplaceAll(r730Clusters, "\n", "\\n") + "' ;;\n" +
		"\"cluster kf\") echo 'apiVersion: v1' ;;\nesac\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", "")
	f := fakeAppfw{ready: true}
	a := f.appfw(t)
	a.Rancher, a.RancherPath = nil, bin
	if st := a.Status(context.Background()); st.State != AppfwReady || st.Framework != "appfw" {
		t.Fatalf("status %+v, want ready appfw", st)
	}
	// Rancher's own complaint reaches the status when it still fails.
	a.RancherPath = filepath.Join(t.TempDir(), "missing")
	if st := a.Status(context.Background()); st.State != AppfwUnknown || st.Error == "" {
		t.Fatalf("status %+v, want unknown with a reason", st)
	}
}

func TestRancherEnvSetsHomeOnlyWhenUnset(t *testing.T) {
	if got := rancherEnv([]string{"PATH=/usr/bin"}); !slicesContainsPrefix(got, "HOME=/") {
		t.Fatalf("no HOME added: %v", got)
	}
	if got := rancherEnv([]string{"PATH=/usr/bin", "HOME="}); !slicesContainsPrefix(got, "HOME=/") {
		t.Fatalf("empty HOME kept: %v", got)
	}
	in := []string{"HOME=/home/x"}
	if got := rancherEnv(in); len(got) != 1 || got[0] != "HOME=/home/x" {
		t.Fatalf("HOME changed: %v", got)
	}
}

func slicesContainsPrefix(s []string, p string) bool {
	for _, v := range s {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}
