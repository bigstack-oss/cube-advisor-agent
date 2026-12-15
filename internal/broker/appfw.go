package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// App-framework is the RKE2 cluster Rancher runs on CubeCOS VMs for CubeCMP
// and CubeAIR. The agent reaches it the way CubeCOS's own sdk_app.sh does:
// the framework is the Rancher cluster other than "local", and its kubeconfig
// comes from `rancher cluster kf`, kept 0600 under DefaultAppfwDir.
const (
	DefaultAppfwRancher = "/usr/local/bin/rancher"
	DefaultAppfwDir     = "/run/cube-advisor-agent/appfw"
	// LegacyAppfwKubeConfig is appctl's copy, on the node that installed
	// app-framework; used only when Rancher gives none.
	LegacyAppfwKubeConfig = "/opt/appfw/kubeconfig"
)

// App-framework states, as GET /status reports them.
const (
	AppfwAbsent      = "absent"      // Rancher lists no framework
	AppfwReady       = "ready"       // its API answers /readyz
	AppfwUnreachable = "unreachable" // listed, but its API does not answer
	AppfwUnknown     = "unknown"     // Rancher itself did not answer
)

// AppfwStatus is one look at app-framework from this node.
type AppfwStatus struct {
	State     string `json:"state"`
	Framework string `json:"framework,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Appfw reaches app-framework from a control node.
type Appfw struct {
	// Dir holds the fetched kubeconfig; "" is DefaultAppfwDir.
	Dir string
	// Rancher runs `rancher args...`; nil runs DefaultAppfwRancher.
	Rancher func(ctx context.Context, args []string) ([]byte, error)
	// Kubectl runs `kubectl args...` with the given kubeconfig; nil runs
	// k3s kubectl.
	Kubectl func(ctx context.Context, kubeconfig string, args []string) (stdout, stderr []byte, err error)
	// Legacy is appctl's kubeconfig; "" is LegacyAppfwKubeConfig.
	Legacy string

	mu sync.Mutex
}

// AppfwAvailable says this node has the Rancher CLI, so it can reach
// app-framework.
func AppfwAvailable() bool {
	fi, err := os.Stat(DefaultAppfwRancher)
	return err == nil && !fi.IsDir() && kubeBinary() != ""
}

func (a *Appfw) dir() string {
	if a.Dir != "" {
		return a.Dir
	}
	return DefaultAppfwDir
}

// KubeConfig is where the fetched kubeconfig lives.
func (a *Appfw) KubeConfig() string { return filepath.Join(a.dir(), "kubeconfig") }

func (a *Appfw) rancher(ctx context.Context, args ...string) ([]byte, error) {
	if a.Rancher != nil {
		return a.Rancher(ctx, args)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, DefaultAppfwRancher, args...).Output()
}

func (a *Appfw) kubectl(ctx context.Context, kc string, args []string) ([]byte, []byte, error) {
	if a.Kubectl != nil {
		return a.Kubectl(ctx, kc, args)
	}
	bin := kubeBinary()
	if bin == "" {
		return nil, nil, errors.New("k3s not found")
	}
	full := append([]string{"kubectl", "--kubeconfig", kc, "--request-timeout", kubeRequestTimeout,
		"--cache-dir", filepath.Join(os.TempDir(), "cube-advisor-agent-appfw-cache")}, args...)
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, full...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// framework names the Rancher cluster that is not "local"; "" when none.
func (a *Appfw) framework(ctx context.Context) (string, error) {
	out, err := a.rancher(ctx, "cluster", "ls", "--format", "{{.Cluster.Name}}")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "local" {
			return l, nil
		}
	}
	return "", nil
}

// fetch writes a fresh kubeconfig for fw, falling back to appctl's copy.
func (a *Appfw) fetch(ctx context.Context, fw string) error {
	kc, err := a.rancher(ctx, "cluster", "kf", fw)
	if err != nil || len(bytes.TrimSpace(kc)) == 0 {
		legacy := a.Legacy
		if legacy == "" {
			legacy = LegacyAppfwKubeConfig
		}
		b, lerr := os.ReadFile(legacy)
		if lerr != nil || len(bytes.TrimSpace(b)) == 0 {
			if err == nil {
				err = errors.New("rancher returned an empty kubeconfig")
			}
			return fmt.Errorf("no kubeconfig for %s: %v", fw, err)
		}
		kc = b
	}
	if err := os.MkdirAll(a.dir(), 0o700); err != nil {
		return err
	}
	tmp := a.KubeConfig() + ".new"
	if err := os.WriteFile(tmp, kc, 0o600); err != nil {
		return err
	}
	a.trustRancher(ctx, tmp, kc)
	return os.Rename(tmp, a.KubeConfig())
}

// trustRancher marks the kubeconfig's clusters insecure-skip-tls-verify when
// it carries no CA, as sdk_app.sh's --insecure-skip-tls-verify does, so the
// shell's plain kubectl works.
func (a *Appfw) trustRancher(ctx context.Context, kc string, body []byte) {
	if bytes.Contains(body, []byte("certificate-authority")) {
		return
	}
	out, _, err := a.kubectl(ctx, kc, []string{"config", "view", "-o", "jsonpath={.clusters[*].name}"})
	if err != nil {
		return
	}
	for _, name := range strings.Fields(string(out)) {
		_, _, _ = a.kubectl(ctx, kc, []string{"config", "set", "clusters." + name + ".insecure-skip-tls-verify", "true"})
	}
}

// Status looks at app-framework now: listed or not, and whether its API
// answers. A kubeconfig that no longer works is fetched again once.
func (a *Appfw) Status(ctx context.Context) AppfwStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	fw, err := a.framework(ctx)
	if err != nil {
		return AppfwStatus{State: AppfwUnknown, Error: "rancher: " + firstLine(err)}
	}
	if fw == "" {
		_ = os.Remove(a.KubeConfig())
		return AppfwStatus{State: AppfwAbsent}
	}
	probe := func() error {
		_, errOut, err := a.kubectl(ctx, a.KubeConfig(), []string{"--request-timeout=10s", "get", "--raw", "/readyz"})
		if err != nil && len(errOut) > 0 {
			return errors.New(strings.TrimSpace(string(errOut)))
		}
		return err
	}
	if _, serr := os.Stat(a.KubeConfig()); serr == nil && probe() == nil {
		return AppfwStatus{State: AppfwReady, Framework: fw}
	}
	if err := a.fetch(ctx, fw); err != nil {
		return AppfwStatus{State: AppfwUnreachable, Framework: fw, Error: firstLine(err)}
	}
	if err := probe(); err != nil {
		return AppfwStatus{State: AppfwUnreachable, Framework: fw, Error: firstLine(err)}
	}
	return AppfwStatus{State: AppfwReady, Framework: fw}
}

// Run runs a checked kube-ro call against app-framework.
func (a *Appfw) Run(ctx context.Context, args []string) ([]byte, []byte, error) {
	if _, err := os.Stat(a.KubeConfig()); err != nil {
		if st := a.Status(ctx); st.State != AppfwReady {
			return nil, nil, fmt.Errorf("app-framework is %s: %s", st.State, st.Error)
		}
	}
	return a.kubectl(ctx, a.KubeConfig(), args)
}

func firstLine(err error) string {
	s, _, _ := strings.Cut(strings.TrimSpace(err.Error()), "\n")
	return s
}

// appfw serves appfw-ro: GET /status, and POST {"args":[...]} to /run with
// kube-ro's checks.
func (s *Server) appfw(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	args := map[string]string{"path": r.URL.Path}
	refuse := func(code int, why string) {
		s.record(r, "broker:appfw", args, false, why, started, 0)
		http.Error(w, why, code)
	}
	if s.Appfw == nil {
		refuse(http.StatusServiceUnavailable, "this node has no Rancher CLI, so appfw-ro cannot reach app-framework")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), CallTimeout)
	defer cancel()
	if r.URL.Path == "/status" {
		b, _ := json.Marshal(s.Appfw.Status(ctx))
		s.record(r, "broker:appfw", args, true, "", started, len(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(append(b, '\n'))
		return
	}
	var in struct {
		Args []string `json:"args"`
	}
	if r.Method != http.MethodPost || r.URL.Path != "/run" || json.NewDecoder(r.Body).Decode(&in) != nil {
		refuse(http.StatusBadRequest, `GET /status, or POST {"args":[...]} to /run`)
		return
	}
	args["args"] = strings.Join(in.Args, " ")
	if err := CheckKubeArgs(in.Args); err != nil {
		refuse(http.StatusForbidden, strings.NewReplacer("a kube-ro", "an appfw-ro", "kube-ro", "appfw-ro").Replace(err.Error()))
		return
	}
	out, errOut, err := s.Appfw.Run(ctx, in.Args)
	if len(out) > MaxResponse {
		out = append(out[:MaxResponse], fmt.Sprintf("\n[broker: answer cut at %d bytes]\n", MaxResponse)...)
	}
	reason, code := "", http.StatusOK
	if err != nil {
		reason, code = err.Error(), http.StatusBadGateway
		out = append(out, errOut...)
		if len(out) == 0 {
			out = []byte(err.Error() + "\n")
		}
	}
	s.record(r, "broker:appfw", args, true, reason, started, len(out))
	w.WriteHeader(code)
	_, _ = w.Write(out)
}

// appfwShell is the Console's app-framework shell: run as root through sudo,
// it opens bash with KUBECONFIG on the fetched kubeconfig.
func appfwShell(rc, kubeconfig string) string {
	return `#!/bin/bash
# appfw-shell: an interactive shell with kubectl on app-framework.
[ -s ` + kubeconfig + ` ] || { echo "app-framework is not reachable from this node; try again later" >&2; exit 1; }
exec bash --rcfile ` + rc + ` -i
`
}

func appfwRC(kubeconfig string) string {
	return `# appfw.bashrc: the Console's app-framework shell.
[ -f /etc/bashrc ] && . /etc/bashrc
export KUBECONFIG=` + kubeconfig + `
PS1='\u@app-framework:\W\$ '
command -v kubectl >/dev/null 2>&1 || alias kubectl='k3s kubectl'
`
}

// writeShell writes appfw-shell and its rcfile into bin.
func (a *Appfw) writeShell(bin string) error {
	rc := filepath.Join(bin, "appfw.bashrc")
	if err := os.WriteFile(rc, []byte(appfwRC(a.KubeConfig())), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(bin, "appfw-shell"), []byte(appfwShell(rc, a.KubeConfig())), 0o755)
}

// AppfwShellPath is the command the Console runs, through sudo, for an
// app-framework session.
func AppfwShellPath(dir string) string { return filepath.Join(dir, "bin", "appfw-shell") }
