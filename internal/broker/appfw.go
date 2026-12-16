package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// App-framework is the RKE2 cluster Rancher runs on CubeCOS VMs for CubeCMP
// and CubeAIR. The agent reaches it the way CubeCOS's own sdk_app.sh does:
// the framework is a Rancher cluster other than "local", and its kubeconfig
// comes from `rancher cluster kf`, kept 0600 under DefaultAppfwDir. CubeCMP
// adds its own RKE2 clusters to the same Rancher, so with several listed the
// framework is the one appctl's kubeconfig points at, or the one named as the
// installer names it.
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
	AppfwReady       = "ready"       // its API answers GET /version
	AppfwRefused     = "refused"     // its API answers, but with 401 or 403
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
	// RancherPath is the Rancher CLI the default Rancher runs; "" is
	// DefaultAppfwRancher.
	RancherPath string

	mu   sync.Mutex
	last string // the last state logged
}

// appfwNames are the names the installers give app-framework.
var appfwNames = []string{"app-framework", "appfw"}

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
	bin := a.RancherPath
	if bin == "" {
		bin = DefaultAppfwRancher
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = rancherEnv(os.Environ())
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil && errOut.Len() > 0 {
		err = fmt.Errorf("%v: %s", err, lastLine(errOut.String()))
	}
	return out, err
}

// rancherEnv is env with HOME set: systemd starts the agent without one, and
// the Rancher CLI refuses to run then ("$HOME is not defined").
func rancherEnv(env []string) []string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "HOME="); ok && v != "" {
			return env
		}
	}
	home := "/root"
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		home = u.HomeDir
	}
	return append(env, "HOME="+home)
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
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

// framework names app-framework among the Rancher clusters; "" when Rancher
// lists none but "local". One other cluster is the framework; among several
// it is the one appctl's kubeconfig points at, else the one with an
// installer's name, else none can be told apart and that is an error.
func (a *Appfw) framework(ctx context.Context) (string, error) {
	out, err := a.rancher(ctx, "cluster", "ls", "--format", "{{.Cluster.ID}} {{.Cluster.Name}}")
	if err != nil {
		return "", err
	}
	type cluster struct{ id, name string }
	var cs []cluster
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		c := cluster{id: f[0], name: f[len(f)-1]}
		if c.id == "local" || c.name == "local" {
			continue
		}
		cs = append(cs, c)
	}
	switch len(cs) {
	case 0:
		return "", nil
	case 1:
		return cs[0].name, nil
	}
	if id := legacyClusterID(a.legacy()); id != "" {
		for _, c := range cs {
			if c.id == id {
				return c.name, nil
			}
		}
	}
	for _, n := range appfwNames {
		for _, c := range cs {
			if c.name == n {
				return c.name, nil
			}
		}
	}
	names := make([]string, len(cs))
	for i, c := range cs {
		names[i] = c.name
	}
	return "", fmt.Errorf("rancher lists %d clusters (%s) and none is app-framework", len(cs), strings.Join(names, ", "))
}

func (a *Appfw) legacy() string {
	if a.Legacy != "" {
		return a.Legacy
	}
	return LegacyAppfwKubeConfig
}

// legacyClusterID is the Rancher cluster id appctl's kubeconfig points at
// (its server ends /k8s/clusters/<id>); "" when it names none.
func legacyClusterID(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "server:") {
			continue
		}
		_, id, ok := strings.Cut(l, "/k8s/clusters/")
		if !ok {
			continue
		}
		id = strings.Trim(id, "\"' /")
		if id != "" {
			return id
		}
	}
	return ""
}

// fetch writes a fresh kubeconfig for fw, falling back to appctl's copy.
func (a *Appfw) fetch(ctx context.Context, fw string) error {
	kc, err := a.rancher(ctx, "cluster", "kf", fw)
	if err != nil || len(bytes.TrimSpace(kc)) == 0 {
		b, lerr := os.ReadFile(a.legacy())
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
	st := a.status(ctx)
	line := "agent: app-framework is " + st.State
	if st.Framework != "" {
		line += " (" + st.Framework + ")"
	}
	if st.Error != "" {
		line += ": " + st.Error
	}
	if line != a.last {
		a.last = line
		log.Print(line)
	}
	return st
}

func (a *Appfw) status(ctx context.Context) AppfwStatus {
	fw, err := a.framework(ctx)
	if err != nil {
		return AppfwStatus{State: AppfwUnknown, Error: "rancher: " + firstLine(err)}
	}
	if fw == "" {
		_ = os.Remove(a.KubeConfig())
		return AppfwStatus{State: AppfwAbsent}
	}
	if _, serr := os.Stat(a.KubeConfig()); serr == nil {
		if st := a.probe(ctx, fw); st.State == AppfwReady {
			return st
		}
	}
	if err := a.fetch(ctx, fw); err != nil {
		return AppfwStatus{State: AppfwUnreachable, Framework: fw, Error: firstLine(err)}
	}
	return a.probe(ctx, fw)
}

// probe reads /version, which every apiserver and Rancher's cluster proxy
// serve to any user; Rancher's proxy answers 404 for /readyz and /livez.
func (a *Appfw) probe(ctx context.Context, fw string) AppfwStatus {
	_, errOut, err := a.kubectl(ctx, a.KubeConfig(), []string{"--request-timeout=10s", "get", "--raw", "/version"})
	if err == nil {
		return AppfwStatus{State: AppfwReady, Framework: fw}
	}
	if len(errOut) > 0 {
		err = errors.New(strings.TrimSpace(string(errOut)))
	}
	why := firstLine(err)
	switch {
	case strings.Contains(why, "(Unauthorized)"):
		return AppfwStatus{State: AppfwRefused, Framework: fw, Error: "401 Unauthorized: " + why}
	case strings.Contains(why, "(Forbidden)"):
		return AppfwStatus{State: AppfwRefused, Framework: fw, Error: "403 Forbidden: " + why}
	}
	return AppfwStatus{State: AppfwUnreachable, Framework: fw, Error: why}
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
