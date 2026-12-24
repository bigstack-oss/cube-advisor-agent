package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/signal"
	"os/user"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/bigstack-oss/cube-advisor-agent/internal/agent"
	"github.com/bigstack-oss/cube-advisor-agent/internal/broker"
	"github.com/bigstack-oss/cube-advisor-agent/internal/console"
	"github.com/bigstack-oss/cube-advisor-agent/internal/identity"
	"github.com/bigstack-oss/cube-advisor-agent/internal/openstack"
	"github.com/bigstack-oss/cube-advisor-agent/internal/toolplane"
	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnel"
	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// runCmd connects to the SaaS and serves the tool plane, forever.
//
// The connection is outbound-only wss over mTLS: the identity enrollment
// issued is the client certificate, and the SaaS's tunnel endpoint must
// present a certificate chaining to the same enrollment CA — the agent trusts
// nothing else, and there is no flag to loosen that. Websocket framing is what
// lets the single outbound connection traverse egress proxies that only pass
// HTTPS.
func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	addr := fs.String("server", "",
		"SaaS tunnel address, host:port (default: the address enrolment persisted)")
	dir := fs.String("dir", identity.DefaultDir, "where the identity is stored")
	auditPath := fs.String("audit", "/var/log/cube-advisor-agent/toolcalls.log",
		"append-only audit log of every tool call served")
	// Accepted and ignored: the probe plane moved to an approved script.
	_ = fs.Bool("probes", false, "ignored; kept so existing unit files still start")
	webTargets := fs.String("web-targets", "/etc/cube-advisor-agent/web-targets.json",
		"JSON map of symbolic web target names to host:port this node may proxy; absent means none")
	consoleCA := fs.String("console-ca", identity.TrustedConsoleCAPath,
		"console CA sshd trusts; replaced on rotation only if it already exists")
	consoleAccount := fs.String("console-account", DefaultConsoleAccount,
		"login account of recorded console sessions; its home directory is created if missing")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	// sshd warns on every command when the account has no home directory.
	if home, err := ensureConsoleHome(*consoleAccount, user.Lookup); err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
	} else if home != "" {
		fmt.Fprintf(os.Stderr, "run: created %s, the console account's home directory\n", home)
	}

	serverAddr, err := resolveServerAddr(*addr, *dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return exitUsage
	}

	id, err := identity.Load(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: no usable identity in %s (enroll first): %v\n", *dir, err)
		return exitFailed
	}
	// Once here, to refuse a malformed file where an operator is watching;
	// the handler reads it again per channel.
	webAllow, err := console.LoadWebAllowlist(*webTargets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return exitFailed
	}
	fp, err := id.Fingerprint()
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return exitFailed
	}
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: -server must be host:port: %v\n", err)
		return exitUsage
	}
	tlsCfg, err := id.TLSConfig(host)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return exitFailed
	}

	auditor, err := toolplane.NewFileAuditor(*auditPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: audit log: %v\n", err)
		return exitFailed
	}
	// Read brokers for the sandbox (ADR 0019). A node where they can't start
	// still serves; its sandbox just has no data sources.
	brk := &broker.Server{Dir: broker.DefaultDir, Prometheus: broker.DefaultPrometheus, Audit: auditor,
		CephTable: broker.LocalCephTable, CephRun: broker.LocalCephRun}
	if _, err := openstack.ReadOpenrc(openstack.OpenrcPath); err == nil {
		brk.OpenStack = openstack.NewAdmin(openstack.OpenrcPath)
	}
	// k3s is installed at boot, often after the agent starts: kube-ro and
	// appfw-ro are served from the start and advertised once available.
	brk.KubeRun = broker.LocalKubeRun
	brk.Appfw = &broker.Appfw{}
	brokersStarted := brk.Start(context.Background())
	if brokersStarted != nil {
		fmt.Fprintf(os.Stderr, "run: brokers not started: %v\n", brokersStarted)
	} else {
		toolplane.SandboxBrokerDir = broker.DefaultDir
		setServedBrokers(brokersNow(brk))
	}
	// Every per-cluster setting the operator configured, through the one path
	// that reads them (ADR 0016). A setting absent from that list does not
	// exist, which is what stops the next one shipping unwired.
	// Background jobs: followed and stopped over the tool plane, started
	// through the recorded shell, deadlines enforced here too.
	jobs := &toolplane.Jobs{Dir: toolplane.DefaultJobsDir}
	reg, states, err := configure(*dir, append(append([]toolplane.Tool{}, toolplane.Tools...), append(toolplane.JobTools(jobs), toolplane.UpdateReadTools(nil)...)...), auditor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		return exitFailed
	}
	// One line per setting, whatever happened to it. A broken setting disables
	// what it enables and never more: the agent starts anyway, because
	// refusing to run would take diagnosis away from the operator at exactly
	// the moment they need it.
	for _, st := range states {
		fmt.Fprintf(os.Stderr, "run: %s\n", st.line)
	}
	// Stated at startup, because "what may this assistant do here" is the
	// question an operator asks of a log and should not have to infer. The
	// same line `config check` ends with, formatted in one place so a check
	// and the run it predicts cannot describe one registry differently.
	fmt.Fprintf(os.Stderr, "run: %s\n", summaryLine(reg))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go jobs.Sweep(ctx)
	go sweepStorageProbe(ctx)

	// A node that reads its peers also relays consoles to them (ADR 0021).
	cons := &console.Handler{NodeID: id.NodeID}
	if broker.PeerReadsAvailable() {
		cons.Peers = broker.LocalNodes
		cons.Audit = relayAuditor(auditor)
		capabilities = []string{tunnelproto.ConsoleRelay}
	}
	capabilities = append(capabilities, tunnelproto.ConsoleEchoState, tunnelproto.JobsCapability, tunnelproto.PackageReceiveCapability,
		tunnelproto.UpdateReadsCapability, tunnelproto.StorageProbeCapability)
	url := "wss://" + serverAddr + tunnel.WSPath
	// The websocket library dials the wss URL as https.
	proxy, proxyLine := egressProxy(*dir, &neturl.URL{Scheme: "https", Host: serverAddr}, http.ProxyFromEnvironment)
	fmt.Fprintf(os.Stderr, "run: %s\n", proxyLine)
	httpClient := tunnel.NewTLSClientVia(tlsCfg, proxy)
	var sentBrokers []string // the brokers the last Hello named
	connect := func(ctx context.Context) (*tunnel.Session, error) {
		conn, err := tunnel.DialWS(ctx, url, nil, httpClient)
		if err != nil {
			return nil, err
		}
		h := helloFor(id.ClusterID, fp)
		sentBrokers = h.Brokers
		sess, err := tunnel.Dial(ctx, conn, helloWithWebTargets(h, *webTargets))
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return sess, nil
	}

	// The console handler is constructed from the identity the agent enrolled
	// with, never from anything the SaaS sends: the node this agent is is a
	// fact about this process, and a node id the caller could influence is a
	// node id a compromised SaaS could pick.
	srv := &agent.Server{
		Tools:   reg,
		Console: cons,
		Web:     webHandler(*webTargets, id.NodeID, auditor),
		Receive: &agent.Receiver{Audit: auditor},
	}
	brokersChanged := make(chan struct{}, 1)
	if brokersStarted == nil {
		go watchBrokers(ctx, brokerWatchEvery, func() []string { return brokersNow(brk) }, brk.Appfw, brokersChanged)
	}
	backoff := tunnel.DefaultBackoff()
	guard := tunnel.DefaultFlapGuard()
	log.Printf("agent %s: serving %d tools, a console and %d web targets for %s/%s via %s",
		version, len(reg.Names()), len(webAllow), id.ClusterID, id.NodeID, serverAddr)

	// Serve until told to stop. Each session ending — network flap, SaaS
	// restart, supersession by a newer agent — is a reason to reconnect, not
	// to exit: an air-gapped operator is not watching this process.
	//
	// The guard is what keeps two agents sharing one identity from fighting at
	// reconnect speed: connect succeeds instantly, the SaaS supersedes the
	// other's session, it reconnects and supersedes ours, forever. Sessions
	// that die young back off hard; sessions that live cost nothing.
	for ctx.Err() == nil {
		sess, err := backoff.Reconnect(ctx, connect, nil)
		if err != nil {
			break // only a cancelled context ends Reconnect
		}
		log.Printf("agent: connected to %s", serverAddr)
		// Recorded, and applied in the background when changed. Never
		// fatal: the next connect writes it again.
		recordConsoleOrigins(ctx, *dir, sess.Ack().ConsoleOrigins)
		// Likewise advisory: which agent the SaaS would install today. The
		// node's tooling compares it with this binary and tells the operator.
		if cur := sess.Ack().CurrentRelease; cur != "" && cur != version {
			log.Printf("agent: this is %s; the Advisor's current release is %s — run `advisor upgrade` on the node to update", version, cur)
		}
		if err := identity.RecordCurrentRelease(*dir, sess.Ack().CurrentRelease); err != nil {
			log.Printf("agent: could not record the current release: %v", err)
		}
		recordConsoleCA(*dir, *consoleCA, sess.Ack().ConsoleCA)
		go enrollPeersOnce(ctx, *dir)
		started := time.Now()
		// A changed broker set reconnects, so the Hello names it.
		sessDone := make(chan struct{})
		go func(sent []string) {
			for {
				select {
				case <-brokersChanged:
					if !slices.Equal(sent, currentBrokers()) {
						log.Printf("agent: brokers changed — reconnecting to report them")
						_ = sess.Close()
						return
					}
				case <-sessDone:
					return
				}
			}
		}(sentBrokers)
		if err := srv.Serve(ctx, sess); err != nil {
			log.Printf("agent: session ended: %v", err)
		}
		close(sessDone)
		_ = sess.Close()
		if d := guard.SessionEnded(time.Since(started)); d > 0 {
			log.Printf("agent: session died young — waiting %s before reconnecting (another agent may hold this identity)",
				d.Round(time.Second))
			if tunnel.Sleep(ctx, d) != nil {
				break
			}
		}
	}
	log.Printf("agent: stopping")
	return exitOK
}

// recordConsoleCA keeps this node's copy of the Advisor's console CA current
// and, where console access was granted, the one sshd trusts. Never fatal.
func recordConsoleCA(dir, trusted, line string) {
	if line == "" {
		return
	}
	if err := identity.RecordConsoleCA(dir, line); err != nil {
		log.Printf("agent: could not record the console CA: %v", err)
		return
	}
	changed, err := identity.RotateTrustedConsoleCA(trusted, line)
	switch {
	case err != nil:
		log.Printf("agent: could not rotate the trusted console CA: %v", err)
	case changed:
		log.Printf("agent: the Advisor's console CA changed; %s now trusts the new one", trusted)
	}
}

// resolveServerAddr picks the tunnel address to dial: an explicit -server
// always wins (bigstack-oss/cube-advisor-agent#19's whole point is that an
// operator need not pass it, not that they cannot), otherwise the address
// enrolment persisted. Neither present is a distinct, actionable refusal
// rather than a confusing dial failure against an empty address.
func resolveServerAddr(explicit, dir string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	persisted, err := identity.LoadServer(dir)
	if err != nil {
		return "", fmt.Errorf("reading the persisted tunnel address: %w", err)
	}
	if persisted == "" {
		return "", fmt.Errorf("no tunnel address: enrol first, or pass -server host:port")
	}
	return persisted, nil
}

// helloFor builds the opening frame. It names no served level or consent: the
// Advisor's own record decides both.
func helloFor(clusterID, fingerprint string) tunnelproto.Hello {
	return tunnelproto.Hello{
		ClusterID:       clusterID,
		Fingerprint:     fingerprint,
		AgentVersion:    version,
		ProtocolVersion: tunnelproto.Version,
		Brokers:         currentBrokers(),
		NodeRole:        nodeRole(),
		Capabilities:    capabilities,
	}
}

// helloWithWebTargets adds the web allowlist as the file reads now, and the
// origin each target calls itself; an unreadable file reports none.
func helloWithWebTargets(h tunnelproto.Hello, path string) tunnelproto.Hello {
	a, err := console.LoadWebAllowlist(path)
	if err != nil {
		log.Printf("agent: web targets not reported: %v", err)
		return h
	}
	if len(a) > 0 {
		h.WebTargets = map[string]string(a)
		h.WebOrigins = webOrigins(a, settingFromFile("cubesys.external"))
	}
	return h
}

// webOrigins is each target's dial address, with a wildcard or loopback host
// replaced by the node's external address; left out when that is unknown.
func webOrigins(a console.WebAllowlist, external string) map[string]string {
	out := map[string]string{}
	for name, hostport := range a {
		host, port, err := net.SplitHostPort(hostport)
		if err != nil {
			continue
		}
		if localHost(host) {
			if external == "" {
				continue
			}
			hostport = net.JoinHostPort(external, port)
		}
		out[name] = hostport
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// localHost reports a wildcard or loopback host, meaning "this node".
func localHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsUnspecified() || ip.IsLoopback())
}

// capabilities is set once the console handler is built.
var capabilities []string

// relayAuditor records console relay opens in the tool-call log.
func relayAuditor(a toolplane.Auditor) func(string, bool, string) {
	return func(node string, allowed bool, reason string) {
		a.RecordToolCall(toolplane.ToolCall{At: time.Now().UTC(), Tool: "console-relay",
			Args: map[string]string{"node": node}, Allowed: allowed, Reason: reason})
	}
}

// webRelayTimeout covers a failed direct dial, the route lookup and the
// relay's own connect.
const webRelayTimeout = 20 * time.Second

// webRelaySSHDir holds the sockets of the relay's shared SSH connections.
// It is under /run, which the tool sandbox replaces, so no tool can reach them.
const webRelaySSHDir = "/run/cube-advisor-agent/relay-ssh"

// webHandler serves the allowlisted web targets. Where the node reads its
// peers and holds an OpenStack credential, a target it cannot route to is
// reached through the leg CubeCOS keeps on that target's network.
func webHandler(targets, nodeID string, a toolplane.Auditor) *console.WebHandler {
	h := &console.WebHandler{Allow: console.FileAllowlist{Path: targets}}
	if !broker.PeerReadsAvailable() {
		return h
	}
	if _, err := os.Stat(openstack.OpenrcPath); err != nil {
		return h
	}
	relay := &console.NetnsRelay{
		OpenStack: openstack.NewAdmin(openstack.OpenrcPath),
		Hostname:  nodeID,
		Audit: func(target string, p console.RelayPlan, err error) {
			reason := ""
			if err != nil {
				reason = err.Error()
			}
			a.RecordToolCall(toolplane.ToolCall{At: time.Now().UTC(), Tool: "web-relay",
				Args:    map[string]string{"target": target, "node": p.Node, "netns": p.Netns, "address": p.IP},
				Allowed: err == nil, Reason: reason})
		},
	}
	// Without the directory every relay opens its own SSH connection.
	if err := os.MkdirAll(webRelaySSHDir, 0o700); err == nil && os.Chmod(webRelaySSHDir, 0o700) == nil {
		relay.ControlDir = webRelaySSHDir
	}
	h.Dial = console.FallbackDialer(nil, relay)
	h.DialTimeout = webRelayTimeout
	return h
}
